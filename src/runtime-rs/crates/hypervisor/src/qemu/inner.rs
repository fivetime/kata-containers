// Copyright (c) 2022 Red Hat
//
// SPDX-License-Identifier: Apache-2.0
//

use super::cmdline_generator::{boot_network_slot, get_network_device, QemuCmdLine};
use super::qmp::Qmp;
use crate::device::driver::vfio_device::DeviceAddress;
use crate::device::pci_path::PciPath;
use crate::device::topology::PCIePort;
use crate::qemu::cmdline_generator::{VfioDeviceConfig, VfioDeviceFdConfig};
use crate::qemu::qmp::get_qmp_socket_path;
use crate::vmm_jail::{VmmJail, VmmUser};
use crate::{
    device::driver::ProtectionDeviceConfig, hypervisor_persist::HypervisorState, selinux,
    HypervisorConfig, MemoryConfig, VcpuThreadIds, VsockDevice, HYPERVISOR_QEMU, KATA_BLK_DEV_TYPE,
    KATA_CCW_DEV_TYPE, KATA_NVDIMM_DEV_TYPE, KATA_SCSI_DEV_TYPE,
};

use crate::utils::{
    block_size_on_host, bytes_to_megs, check_unix_socket_path_len,
    create_dir_all_with_inherit_owner, enter_netns, get_jailer_root, link_rootless_vmm_socket,
    megs_to_bytes, open_netns, set_process_credentials, uses_native_ccw_bus, vm_cleanup,
};

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use kata_sys_util::netns::NetnsGuard;
use kata_types::config::hypervisor::{RootlessUser, VIRTIO_BLK_CCW, VIRTIO_BLK_PCI};
use kata_types::prefix_with_rootless_dir;
use kata_types::rootless::is_rootless;
use kata_types::{
    capabilities::{Capabilities, CapabilityBits},
    config::KATA_PATH,
};
use persist::sandbox_persist::Persist;
use qapi_qmp::MigrationStatus;
use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::convert::{TryFrom, TryInto};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use tokio::time::sleep;
use tokio::time::Instant;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, ChildStderr, Command},
};
use tokio::{
    net::UnixStream,
    sync::{mpsc, Mutex},
};

const VSOCK_SCHEME: &str = "vsock";
const MEMLOCK_HEADROOM_DIVISOR: u64 = 10;

fn open_qemu_pidfd(pid: u32) -> Result<Arc<OwnedFd>> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("open QEMU pidfd");
    }
    Ok(Arc::new(unsafe { OwnedFd::from_raw_fd(fd as i32) }))
}

const QEMU_STDERR_TAIL_LINES: usize = 16;
const QEMU_STDERR_MAX_LINE: usize = 4096;
const EARLY_STDERR_INTERVAL: Duration = Duration::from_millis(50);
const NO_STDERR_OUTPUT: &str = "no output on stderr";

// The task that logs QEMU's stderr may not run while Qmp::new() keeps the
// thread busy, and a pipe nobody reads fills up and blocks QEMU before it
// gets to QMP. A QMP attempt can itself wait for seconds, so the reading
// cannot be left to the time between attempts either.
struct EarlyStderr {
    pipe: File,
    unfinished_line: Vec<u8>,
    tail: VecDeque<String>,
}

impl EarlyStderr {
    fn new(pipe: File) -> Self {
        Self {
            pipe,
            unfinished_line: Vec::new(),
            tail: VecDeque::new(),
        }
    }

    fn read(&mut self, at_end: bool) {
        let mut chunk = [0; 4096];
        while let Ok(len @ 1..) = self.pipe.read(&mut chunk) {
            self.unfinished_line.extend_from_slice(&chunk[..len]);
            while let Some(end) = self.unfinished_line.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.unfinished_line.drain(..=end).collect();
                self.keep(&line[..end]);
            }
            if self.unfinished_line.len() > QEMU_STDERR_MAX_LINE {
                let line = std::mem::take(&mut self.unfinished_line);
                self.keep(&line);
            }
        }
        if at_end && !self.unfinished_line.is_empty() {
            let line = std::mem::take(&mut self.unfinished_line);
            self.keep(&line);
        }
    }

    fn keep(&mut self, line: &[u8]) {
        let line = String::from_utf8_lossy(line).into_owned();
        info!(sl!(), "qemu stderr: {:?}", line);
        if self.tail.len() == QEMU_STDERR_TAIL_LINES {
            self.tail.pop_front();
        }
        self.tail.push_back(line);
    }
}

// Reaping QEMU here would take its PID away, and the sandbox needs that to
// confirm the VMM is gone before it cleans up.
fn qemu_exit_reason(
    pidfd: Option<&OwnedFd>,
    stderr: Option<&StdMutex<EarlyStderr>>,
) -> Option<String> {
    if !pidfd.is_some_and(|pidfd| qemu_is_gone(false, true, Some(pidfd))) {
        return None;
    }
    let mut reason = String::new();
    if let Some(mut stderr) = stderr.and_then(|stderr| stderr.lock().ok()) {
        stderr.read(true);
        reason = stderr.tail.make_contiguous().join("; ");
    }
    // A QEMU that was killed says nothing, and the error would end at its
    // colon.
    if reason.is_empty() {
        reason = NO_STDERR_OUTPUT.to_string();
    }
    Some(reason)
}

struct EarlyStderrReader {
    stop: std::sync::mpsc::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}

impl EarlyStderrReader {
    fn start(stderr: Arc<StdMutex<EarlyStderr>>) -> Self {
        let (stop, stopped) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(EARLY_STDERR_INTERVAL) {
                if let Ok(mut stderr) = stderr.lock() {
                    stderr.read(false);
                }
            }
            if let Ok(mut stderr) = stderr.lock() {
                stderr.read(true);
            }
        });
        Self { stop, thread }
    }

    // Two readers of one pipe would mix up QEMU's lines, so the thread has
    // to be gone before the logging task starts.
    fn finish(self) {
        drop(self.stop);
        let _ = self.thread.join();
    }
}

// The reader thread is gone when this returns, so the logging task can take
// over the pipe.
fn connect_qmp(
    qmp_socket_path: &str,
    pidfd: Option<&OwnedFd>,
    stderr: &ChildStderr,
) -> Result<Qmp> {
    let early_stderr = stderr
        .as_fd()
        .try_clone_to_owned()
        .ok()
        .map(|pipe| Arc::new(StdMutex::new(EarlyStderr::new(File::from(pipe)))));
    let reader = early_stderr.clone().map(EarlyStderrReader::start);

    let qmp = Qmp::new(qmp_socket_path, || {
        qemu_exit_reason(pidfd, early_stderr.as_deref())
    });

    if let Some(reader) = reader {
        reader.finish();
    }
    qmp
}

fn qemu_is_gone(exit_reaped: bool, qmp_connected: bool, pidfd: Option<&OwnedFd>) -> bool {
    if exit_reaped || !qmp_connected {
        return true;
    }
    let Some(pidfd) = pidfd else {
        return false;
    };
    let mut pollfd = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pollfd, 1, 0) };
    rc > 0 && pollfd.revents & libc::POLLIN != 0
}

fn vfio_qdev_id(device_id: &str, index: usize) -> String {
    if index == 0 {
        device_id.to_string()
    } else {
        format!("{device_id}-{index}")
    }
}

#[derive(Debug)]
pub struct QemuInner {
    /// sandbox id
    id: String,

    qemu_process: Mutex<Option<Child>>,
    qemu_pidfd: Option<Arc<OwnedFd>>,
    vm_exited: std::sync::atomic::AtomicBool,
    qmp: Option<Qmp>,

    config: HypervisorConfig,
    devices: Vec<DeviceType>,
    netns: Option<String>,

    exit_notify: Option<mpsc::Sender<()>>,

    // Nova Kata (ADR-052): the VM receives a live migration.
    incoming: Option<crate::migration::MigrateIn>,
    // The block copy of a migration this VM sends (None without one).
    copy: Option<BlockCopy>,
    // The devices this VM exports for the source's copy, the socket they
    // are served on, and whether the source said their last blocks are
    // written: the VM is resumed only then.
    exports: Vec<u64>,
    nbd_socket: Option<String>,

    /// The host user of the VMM (ADR-064), held as long as the shim may
    /// have one running.
    vmm_user: Option<VmmUser>,
    disk_synced: bool,
}

/// Nova Kata (ADR-052): the block copy that precedes the VM a source
/// sends: the devices mirrored into the destination's, and where the
/// transfer stands. query-migrate alone no longer says: the copy's phases
/// are driven from migration_progress, which the sandbox polls.
#[derive(Debug)]
struct BlockCopy {
    indexes: Vec<u64>,
    uri: String,
    params: crate::migration::MigrationParams,
    phase: CopyPhase,
    cancel_requested: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CopyPhase {
    /// The mirrors run until they converge.
    Copying,
    /// The mirrors follow the guest's writes; the VM is sent.
    Ram,
    /// The VM is sent and the guest stopped here for good; the mirrors'
    /// last blocks are written, then the destination is told.
    Syncing,
    /// The transfer failed or was cancelled; the mirrors are stopped and
    /// dismissed, then the end (its status and error) is reported.
    Aborting(String, String),
    Ended(crate::migration::MigrationProgress),
}

/// How the word that the copied blocks are written reached the
/// destination, or not.
enum Told {
    /// The destination acknowledged: it holds the whole VM.
    Acknowledged,
    /// The destination could not be reached at all: it has no word, and
    /// never resumes without one.
    NotReached(String),
    /// The word may have reached it: neither side may resume.
    Unknown(String),
}

const COPY_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const SYNCED_ACK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A connection QEMU is given: the TCP one, or with TLS the VMM's end of
/// the shim's (migration_tls: QEMU here has no TLS of its own).
enum Connection {
    Plain(std::net::TcpStream),
    Carried(std::os::unix::net::UnixStream),
}

impl std::os::fd::AsRawFd for Connection {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        match self {
            Connection::Plain(stream) => stream.as_raw_fd(),
            Connection::Carried(stream) => stream.as_raw_fd(),
        }
    }
}

/// Connect a migration connection for QEMU, TLS or not.
fn connect_for_qemu(address: &std::net::SocketAddr, kind: &str, tls: bool) -> Result<Connection> {
    if tls {
        return crate::migration_tls::connect_carried(
            *address,
            crate::migration::preface(kind),
            COPY_CONNECT_TIMEOUT,
        )
        .map(Connection::Carried);
    }
    connect_with_preface(address, kind).map(Connection::Plain)
}

/// Connect a migration connection in the host's network namespace and say
/// what it carries.
fn connect_with_preface(address: &std::net::SocketAddr, kind: &str) -> Result<std::net::TcpStream> {
    use std::io::Write;
    let mut stream = std::net::TcpStream::connect_timeout(address, COPY_CONNECT_TIMEOUT)
        .with_context(|| format!("migration_failed: connect to {address}"))?;
    stream
        .set_nodelay(true)
        .context("migration_failed: the connection")?;
    stream
        .write_all(&crate::migration::preface(kind))
        .with_context(|| format!("migration_failed: the preface to {address}"))?;
    Ok(stream)
}

/// Tell the destination that the copied blocks are all written, and read
/// its acknowledgement. With TLS the word is said only once the
/// destination's certificate was verified, and the destination takes it
/// only of a source of the CA (migration_tls): nothing else on the
/// migration network can resume a VM before its blocks are written.
fn tell_synced(address: &std::net::SocketAddr, tls: bool) -> Told {
    use std::io::{Read, Write};
    let mut stream = match std::net::TcpStream::connect_timeout(address, COPY_CONNECT_TIMEOUT) {
        Ok(stream) => stream,
        Err(error) => return Told::NotReached(format!("connect to {address}: {error}")),
    };
    let _ = stream.set_nodelay(true);
    if let Err(error) =
        stream.write_all(&crate::migration::preface(crate::migration::PREFACE_SYNCED))
    {
        return Told::Unknown(format!("the word to {address}: {error}"));
    }
    let _ = stream.set_read_timeout(Some(SYNCED_ACK_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SYNCED_ACK_TIMEOUT));
    let mut answer = [0u8; 3];
    let read = if tls {
        // A handshake that fails says nothing to the destination: it never
        // resumes without the word.
        match crate::migration_tls::connect_blocking(
            stream,
            address.ip(),
            std::path::Path::new(crate::migration_tls::TLS_DIR),
        ) {
            Ok(mut secure) => secure.read_exact(&mut answer),
            Err(error) => return Told::NotReached(format!("the TLS of {address}: {error:#}")),
        }
    } else {
        stream.read_exact(&mut answer)
    };
    match read {
        Ok(()) if answer == crate::migration::PREFACE_ACK => Told::Acknowledged,
        Ok(()) => Told::Unknown(format!("the answer of {address}: {answer:?}")),
        Err(error) => Told::Unknown(format!("the answer of {address}: {error}")),
    }
}

fn copy_bytes(jobs: &[super::qmp::MirrorJob]) -> (u64, u64) {
    jobs.iter().fold((0, 0), |(done, total), job| {
        (done + job.offset, total + job.len)
    })
}

impl QemuInner {
    pub fn new(exit_notify: mpsc::Sender<()>) -> QemuInner {
        QemuInner {
            id: "".to_string(),
            qemu_process: Mutex::new(None),
            qemu_pidfd: None,
            vm_exited: std::sync::atomic::AtomicBool::new(false),
            qmp: None,
            config: Default::default(),
            devices: Vec::new(),
            netns: None,

            exit_notify: Some(exit_notify),
            incoming: None,
            copy: None,
            exports: Vec::new(),
            nbd_socket: None,
            vmm_user: None,
            disk_synced: false,
        }
    }

    /// Nova Kata (ADR-052): the sandbox's annotations ask this VM to
    /// receive a migration; set before start_vm.
    pub(crate) fn set_incoming(&mut self, incoming: Option<crate::migration::MigrateIn>) {
        self.incoming = incoming;
    }

    fn network_pins(&self) -> HashMap<String, (String, i64, bool)> {
        self.incoming
            .as_ref()
            .map(|incoming| {
                incoming
                    .networks
                    .iter()
                    .map(|pin| (pin.mac.clone(), (pin.bus.clone(), pin.slot, pin.modern)))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn migration_send(
        &mut self,
        uri: &str,
        params: &crate::migration::MigrationParams,
    ) -> Result<()> {
        let address = crate::migration::tcp_address(uri)?;
        if self.copy.is_some() {
            return Err(anyhow!("migration_invalid: a migration is under way"));
        }
        let qmp = self
            .qmp
            .as_mut()
            .context("migration_unsupported: QMP is not connected")?;
        // TLS of libvirt's certificates, ended by the shim; the
        // destination's certificate must name the address connected to.
        if params.tls {
            crate::migration_tls::check(std::path::Path::new(crate::migration_tls::TLS_DIR))?;
        }
        // The shim runs in the host's network namespace, QEMU in the
        // sandbox's: the shim connects, QEMU gets the connection.
        if params.copy.is_empty() {
            let stream = connect_for_qemu(&address, crate::migration::PREFACE_RAM, params.tls)?;
            return qmp.migration_send(&stream, params);
        }
        // A block copy first: each device is mirrored into the
        // destination's export over a connection of its own; the VM
        // follows once the mirrors converged (copy_progress).
        let mut indexes = params.copy.clone();
        indexes.sort_unstable();
        indexes.dedup();
        let mut started = Vec::new();
        for &index in &indexes {
            let result = connect_for_qemu(&address, crate::migration::PREFACE_NBD, params.tls)
                .and_then(|stream| qmp.mirror_start(index, &stream, params.max_bandwidth));
            if let Err(error) = result {
                for &done in &started {
                    let _ = qmp.mirror_cancel(done, true);
                }
                Self::settle_mirrors(qmp, &started);
                return Err(error);
            }
            started.push(index);
        }
        self.copy = Some(BlockCopy {
            indexes,
            uri: uri.to_string(),
            params: params.clone(),
            phase: CopyPhase::Copying,
            cancel_requested: false,
        });
        Ok(())
    }

    /// Wait for cancelled mirrors to conclude and dismiss them, so that a
    /// later send finds no job of theirs.
    fn settle_mirrors(qmp: &mut Qmp, indexes: &[u64]) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let pending = match qmp.mirror_jobs() {
                Ok(jobs) => jobs
                    .iter()
                    .any(|job| indexes.contains(&job.index) && !job.concluded),
                Err(_) => false,
            };
            if !pending || std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        for &index in indexes {
            qmp.mirror_dismiss(index);
        }
    }

    pub(crate) fn migration_progress(&mut self) -> Result<crate::migration::MigrationProgress> {
        if self.copy.is_some() {
            return self.copy_progress();
        }
        let qmp = self
            .qmp
            .as_mut()
            .context("migration_unsupported: QMP is not connected")?;
        let mut progress = qmp.migration_progress()?;
        // A destination whose devices the source copies has the whole VM
        // only once the source said their last blocks are written.
        if !self.exports.is_empty() && progress.status == "completed" && !self.disk_synced {
            progress.status = "active".to_string();
            progress.phase = "syncing".to_string();
        }
        Ok(progress)
    }

    /// The block copy's phases, driven by each poll; the end is kept.
    fn copy_progress(&mut self) -> Result<crate::migration::MigrationProgress> {
        use crate::migration::MigrationProgress;
        let qmp = self
            .qmp
            .as_mut()
            .context("migration_unsupported: QMP is not connected")?;
        let copy = self.copy.as_mut().expect("a copy is under way");
        let active = |phase: &str, jobs: &[super::qmp::MirrorJob]| {
            let (disk_transferred, disk_total) = copy_bytes(jobs);
            MigrationProgress {
                status: "active".to_string(),
                disk_transferred,
                disk_total,
                phase: phase.to_string(),
                ..Default::default()
            }
        };
        loop {
            match copy.phase.clone() {
                CopyPhase::Ended(progress) => return Ok(progress),
                CopyPhase::Copying => {
                    let jobs = qmp.mirror_jobs()?;
                    if copy.cancel_requested {
                        for &index in &copy.indexes {
                            let _ = qmp.mirror_cancel(index, true);
                        }
                        copy.phase = CopyPhase::Aborting("cancelled".to_string(), String::new());
                        continue;
                    }
                    if let Some(failed) = jobs.iter().find(|job| {
                        copy.indexes.contains(&job.index)
                            && (job.concluded || !job.error.is_empty())
                    }) {
                        let error = format!(
                            "the copy of {} failed: {}",
                            super::qmp::block_node_name(failed.index),
                            failed.error
                        );
                        for &index in &copy.indexes {
                            let _ = qmp.mirror_cancel(index, true);
                        }
                        copy.phase = CopyPhase::Aborting("failed".to_string(), error);
                        continue;
                    }
                    let converged = copy
                        .indexes
                        .iter()
                        .all(|index| jobs.iter().any(|job| job.index == *index && job.ready));
                    if !converged {
                        return Ok(active("copying", &jobs));
                    }
                    // The mirrors follow the guest's writes: the VM goes.
                    let (done, total) = copy_bytes(&jobs);
                    info!(
                        sl!(),
                        "the copy converged at {}/{} bytes; the VM follows", done, total
                    );
                    let address = crate::migration::tcp_address(&copy.uri)?;
                    let sent =
                        connect_for_qemu(&address, crate::migration::PREFACE_RAM, copy.params.tls)
                            .and_then(|stream| qmp.migration_send(&stream, &copy.params));
                    match sent {
                        Ok(()) => copy.phase = CopyPhase::Ram,
                        Err(error) => {
                            for &index in &copy.indexes {
                                let _ = qmp.mirror_cancel(index, true);
                            }
                            copy.phase = CopyPhase::Aborting(
                                "failed".to_string(),
                                format!("send the VM: {error:#}"),
                            );
                        }
                    }
                }
                CopyPhase::Ram => {
                    let mut progress = qmp.migration_progress()?;
                    let jobs = qmp.mirror_jobs()?;
                    let (disk_transferred, disk_total) = copy_bytes(&jobs);
                    progress.disk_transferred = disk_transferred;
                    progress.disk_total = disk_total;
                    progress.phase = "ram".to_string();
                    match progress.status.as_str() {
                        "completed" => {
                            info!(
                                sl!(),
                                "the VM's transfer completed; the copy ends from {}/{} bytes",
                                disk_transferred,
                                disk_total
                            );
                            // The guest is stopped here for good (return
                            // path: the destination loaded the state). The
                            // mirrors write their last blocks and end;
                            // nothing pivots.
                            for &index in &copy.indexes {
                                if let Err(error) = qmp.mirror_cancel(index, false) {
                                    warn!(sl!(), "end the copy of {}: {:?}", index, error);
                                }
                            }
                            copy.phase = CopyPhase::Syncing;
                        }
                        "failed" | "cancelled" => {
                            // QEMU resumed the VM here; the mirrors stop.
                            for &index in &copy.indexes {
                                let _ = qmp.mirror_cancel(index, true);
                            }
                            copy.phase = CopyPhase::Aborting(
                                progress.status.clone(),
                                progress.error.clone(),
                            );
                        }
                        _ => return Ok(progress),
                    }
                }
                CopyPhase::Syncing => {
                    let jobs = qmp.mirror_jobs()?;
                    let pending = copy
                        .indexes
                        .iter()
                        .any(|index| jobs.iter().any(|job| job.index == *index && !job.concluded));
                    if pending {
                        return Ok(active("syncing", &jobs));
                    }
                    let (disk_transferred, disk_total) = copy_bytes(&jobs);
                    info!(
                        sl!(),
                        "the copy ended at {}/{} bytes", disk_transferred, disk_total
                    );
                    let failed = jobs
                        .iter()
                        .find(|job| copy.indexes.contains(&job.index) && !job.error.is_empty())
                        .cloned();
                    for &index in &copy.indexes {
                        qmp.mirror_dismiss(index);
                    }
                    let ram = qmp.migration_progress().unwrap_or_default();
                    let mut ended = MigrationProgress {
                        status: "failed".to_string(),
                        transferred: ram.transferred,
                        remaining: ram.remaining,
                        total_ms: ram.total_ms,
                        downtime_ms: ram.downtime_ms,
                        disk_transferred,
                        disk_total,
                        phase: "syncing".to_string(),
                        ..Default::default()
                    };
                    if let Some(job) = failed {
                        // The destination's device misses the last blocks,
                        // and it never resumes without the word: this VM
                        // holds the whole root and runs on (one writer).
                        ended.error = format!(
                            "the last blocks of {} were not written to the destination: {}; the VM runs on here",
                            super::qmp::block_node_name(job.index),
                            job.error
                        );
                        if let Err(error) = qmp.qmp_cont() {
                            error!(sl!(), "resume the VM whose copy failed: {:?}", error);
                        }
                    } else {
                        let address = crate::migration::tcp_address(&copy.uri)?;
                        match tell_synced(&address, copy.params.tls) {
                            Told::Acknowledged => ended.status = "completed".to_string(),
                            Told::NotReached(error) => {
                                ended.error = format!(
                                    "the destination was not told that the copy is written: {error}; the VM runs on here"
                                );
                                if let Err(error) = qmp.qmp_cont() {
                                    error!(
                                        sl!(),
                                        "resume the VM the destination lost: {:?}", error
                                    );
                                }
                            }
                            Told::Unknown(error) => {
                                // The word may have arrived: the destination
                                // may run the VM. Neither is resumed here;
                                // the operator decides.
                                ended.undecided = true;
                                ended.error = format!(
                                    "the destination's word on the copy was not read: {error}; neither VM is resumed"
                                );
                            }
                        }
                    }
                    copy.phase = CopyPhase::Ended(ended);
                }
                CopyPhase::Aborting(status, error) => {
                    let jobs = qmp.mirror_jobs()?;
                    let pending = copy
                        .indexes
                        .iter()
                        .any(|index| jobs.iter().any(|job| job.index == *index && !job.concluded));
                    if pending {
                        return Ok(active("copying", &jobs));
                    }
                    let (disk_transferred, disk_total) = copy_bytes(&jobs);
                    for &index in &copy.indexes {
                        qmp.mirror_dismiss(index);
                    }
                    copy.phase = CopyPhase::Ended(MigrationProgress {
                        status,
                        error,
                        disk_transferred,
                        disk_total,
                        ..Default::default()
                    });
                }
            }
        }
    }

    pub(crate) fn migration_cancel(&mut self) -> Result<()> {
        if let Some(copy) = self.copy.as_mut() {
            match copy.phase {
                CopyPhase::Copying => {
                    // The next poll stops the mirrors; the VM never left.
                    copy.cancel_requested = true;
                    return Ok(());
                }
                CopyPhase::Ram => {}
                // Too late: the guest is stopped here and the destination
                // has the state; the copy's end decides.
                _ => return Ok(()),
            }
        }
        self.qmp
            .as_mut()
            .context("migration_unsupported: QMP is not connected")?
            .migration_cancel()
    }

    /// The destination: whether the migration is TLS, its certificates
    /// checked before anything is accepted.
    pub(crate) fn migration_incoming_tls(&self) -> Result<bool> {
        let tls = self
            .incoming
            .as_ref()
            .context("migration_invalid: this VM does not receive a migration")?
            .tls;
        if tls {
            crate::migration_tls::check(std::path::Path::new(crate::migration_tls::TLS_DIR))?;
        }
        Ok(tls)
    }

    /// The destination: export the devices the source copies, on a unix
    /// socket of the sandbox the shim bridges to. None without a copy.
    pub(crate) fn migration_exports_start(&mut self) -> Result<Option<String>> {
        let incoming = self
            .incoming
            .as_ref()
            .context("migration_invalid: this VM does not receive a migration")?;
        let indexes = incoming.copied_indexes();
        if indexes.is_empty() || !self.exports.is_empty() {
            return Ok(self.nbd_socket.clone());
        }
        let socket = format!("{}/nbd.sock", crate::utils::get_sandbox_path(&self.id));
        let _ = std::fs::remove_file(&socket);
        let listener = std::os::unix::net::UnixListener::bind(&socket)
            .with_context(|| format!("migration_failed: listen at {socket}"))?;
        self.qmp
            .as_mut()
            .context("migration_unsupported: QMP is not connected")?
            .nbd_exports_start(&listener, &indexes)?;
        self.exports = indexes;
        self.nbd_socket = Some(socket.clone());
        Ok(Some(socket))
    }

    /// The source said the copied blocks are all written.
    pub(crate) fn mark_disk_synced(&mut self) {
        self.disk_synced = true;
    }

    /// The exports end before the VM runs here.
    pub(crate) fn migration_exports_stop(&mut self) -> Result<()> {
        if self.exports.is_empty() {
            return Ok(());
        }
        let indexes = std::mem::take(&mut self.exports);
        let result = self
            .qmp
            .as_mut()
            .context("migration_unsupported: QMP is not connected")?
            .nbd_exports_stop(&indexes);
        if let Some(socket) = self.nbd_socket.take() {
            let _ = std::fs::remove_file(socket);
        }
        result
    }

    /// The listener of the migration this VM receives, bound in the host's
    /// network namespace, where the shim runs; QEMU runs in the sandbox's.
    pub(crate) fn migration_listen(&self) -> Result<std::net::TcpListener> {
        let uri = &self
            .incoming
            .as_ref()
            .context("migration_invalid: this VM does not receive a migration")?
            .uri;
        let address = crate::migration::tcp_address(uri)?;
        std::net::TcpListener::bind(address)
            .with_context(|| format!("migration_failed: listen on {address}"))
    }

    /// The source connected: QEMU receives the VM over the connection.
    pub(crate) fn migration_accepted(&mut self, stream: &impl std::os::fd::AsRawFd) -> Result<()> {
        self.qmp
            .as_mut()
            .context("migration_unsupported: QMP is not connected")?
            .migration_incoming_stream(stream)
    }

    pub(crate) fn migration_block_places(&self) -> Result<HashMap<u64, (String, i64)>> {
        Ok(self
            .qmp
            .as_ref()
            .context("migration_unsupported: QMP is not connected")?
            .migration_block_places())
    }

    pub(crate) fn migration_networks(&self) -> Result<Vec<crate::migration::NetworkPin>> {
        Ok(self
            .qmp
            .as_ref()
            .context("migration_unsupported: QMP is not connected")?
            .migration_networks())
    }

    pub(crate) async fn prepare_vm(
        &mut self,
        id: &str,
        netns: Option<String>,
        selinux_label: Option<String>,
    ) -> Result<()> {
        info!(sl!(), "Preparing QEMU VM");
        self.id = id.to_string();
        self.netns = netns;

        self.config.set_selinux_label(selinux_label);

        let vm_path =
            Path::new(prefix_with_rootless_dir(KATA_PATH).as_str()).join(self.id.as_str());
        create_dir_all_with_inherit_owner(vm_path, 0o750)?;

        Ok(())
    }

    pub(crate) async fn start_vm(&mut self, _timeout: i32) -> Result<()> {
        info!(sl!(), "Starting QEMU VM");
        let netns = self.netns.clone().unwrap_or_default();

        // Create the runtime directory (side-effect of get_jailer_root) before
        // QemuCmdLine::new() binds qmp.sock inside it. With shared_fs=none,
        // prepare_before_start_vm() never calls get_jailer_root(), so it must
        // be done here explicitly. In rootless mode the path is under XDG_RUNTIME_DIR.
        let jailer_root = self.get_jailer_root().await?;

        check_bpf_enabled(self.config.security_info.seccomp_sandbox.as_deref());

        // Nova Kata (ADR-064): QEMU has a user, a root directory and limits of
        // its own. Upstream's rootless mode runs the shim itself as a user.
        let jail = if is_rootless() {
            None
        } else {
            let (user, jail) = self.prepare_jail().await?;
            self.vmm_user = Some(user);
            Some(std::sync::Arc::new(jail))
        };
        let child_jail = jail.clone();

        // CAUTION: since 'cmdline' contains file descriptors that have to stay
        // open until spawn() is called to launch qemu later in this function,
        // 'cmdline' has to live at least until spawn() is called
        let mut cmdline = QemuCmdLine::new(&self.id, &self.config)?;
        let incoming = self.incoming.is_some();
        if incoming {
            cmdline.add_incoming();
            cmdline.set_network_pins(self.network_pins());
        }

        let mut passthrough = Vec::new();
        for device in &self.devices {
            if let DeviceType::VfioModern(vfio_dev) = device {
                let vfio_device = vfio_dev.lock().await;
                if vfio_device.device.device_type == VfioDeviceType::MediatedAp {
                    continue;
                }
                if let Some(iommufd) = &vfio_device.device.iommufd {
                    passthrough.extend(iommufd.cdevs.iter().map(|cdev| cdev.devnode.clone()));
                }
            }
        }
        wait_until_released(passthrough)
            .await
            .context("wait for passthrough devices")
            .map_err(VmmNotSpawned)?;

        for device in &mut self.devices {
            match device {
                DeviceType::ShareFs(share_fs_dev) => {
                    if share_fs_dev.config.fs_type == "virtio-fs" {
                        let mut sock_path = PathBuf::from(&share_fs_dev.config.sock_path);
                        if is_rootless() {
                            sock_path = link_rootless_vmm_socket(&self.id, &sock_path)
                                .context("link rootless virtiofsd socket")?;
                        }
                        check_unix_socket_path_len(&sock_path)?;
                        cmdline.add_virtiofs_share(
                            &sock_path.to_string_lossy(),
                            &share_fs_dev.config.mount_tag,
                            share_fs_dev.config.queue_size,
                        )?;
                    }
                }
                DeviceType::Vsock(vsock_dev) => {
                    let fd = vsock_dev.init_config().await?;
                    cmdline.add_vsock(fd, vsock_dev.config.guest_cid)?;
                }
                DeviceType::BlockModern(ref block_device) => {
                    info!(sl!(), "Starting QMP hotplug for BlockModern device");
                    // Limits of a device (ADR-051) are given through QMP to a
                    // device of the running VM only.
                    if block_device.lock().await.config.io_limits.is_some() {
                        return Err(anyhow!(
                            "volume_qos_unsupported: qemu keeps limits only of a device added to a running VM"
                        ));
                    }

                    // First, snapshot parameters within the lock.
                    // Do not hold the lock across the 'await' point of the hotplug operation to avoid blocking.
                    let (
                        device_id,
                        path_on_host,
                        vmdk,
                        is_direct,
                        is_readonly,
                        discard_unmap,
                        serial_override,
                        driver_option,
                    ) = {
                        let device_locked = block_device.lock().await;
                        let device_id = device_locked.device_id.clone();
                        let cfg = &device_locked.config;
                        (
                            device_id,
                            cfg.path_on_host.clone(),
                            cfg.source.clone(),
                            cfg.is_direct
                                .unwrap_or(self.config.blockdev_info.block_device_cache_direct),
                            cfg.is_readonly,
                            cfg.discard_unmap,
                            cfg.serial_override.clone(),
                            cfg.driver_option.clone(),
                        )
                    };
                    if path_on_host == self.config.boot_info.initrd {
                        // If this block device represents initrd we ignore it here, it
                        // will be handled elsewhere by adding `-initrd` to the qemu
                        // command line.
                        continue;
                    }
                    match driver_option.as_str() {
                        KATA_NVDIMM_DEV_TYPE => {
                            cmdline.add_nvdimm(&path_on_host, is_readonly, incoming)?
                        }
                        KATA_CCW_DEV_TYPE | KATA_BLK_DEV_TYPE | KATA_SCSI_DEV_TYPE => {
                            let serial = if serial_override.is_empty() {
                                None
                            } else {
                                Some(serial_override.as_str())
                            };
                            cmdline.add_block_device(
                                device_id.as_str(),
                                &path_on_host,
                                &vmdk,
                                is_direct,
                                is_readonly,
                                driver_option.as_str() == KATA_SCSI_DEV_TYPE,
                                discard_unmap,
                                serial,
                            )?
                        }
                        unsupported => {
                            info!(sl!(), "unsupported block device driver: {}", unsupported)
                        }
                    }
                }
                DeviceType::Network(network) => {
                    // we need ensure add_network_device happens in netns.
                    let _netns_guard = NetnsGuard::new(&netns).context("new netns guard")?;

                    cmdline.add_network_device(
                        &network.config.host_dev_name,
                        network.config.guest_mac.clone().unwrap(),
                        network.config.queue_num.max(1) as u32,
                    )?;
                }
                DeviceType::Protection(prot_dev) => match &prot_dev.config {
                    ProtectionDeviceConfig::SevSnp(sev_snp_cfg) => {
                        if sev_snp_cfg.is_snp {
                            cmdline.add_sev_snp_protection_device(
                                sev_snp_cfg.cbitpos,
                                sev_snp_cfg.phys_addr_reduction,
                                &sev_snp_cfg.firmware,
                                &sev_snp_cfg.host_data,
                            )
                        } else {
                            cmdline.add_sev_protection_device(
                                sev_snp_cfg.cbitpos,
                                sev_snp_cfg.phys_addr_reduction,
                                &sev_snp_cfg.firmware,
                            )
                        }
                    }
                    ProtectionDeviceConfig::Se => cmdline.add_se_protection_device(),
                    ProtectionDeviceConfig::Tdx(tdx_config) => cmdline.add_tdx_protection_device(
                        &tdx_config.id,
                        &tdx_config.firmware,
                        tdx_config.qgs_port,
                        &tdx_config.mrconfigid,
                        tdx_config.debug,
                    ),
                },
                DeviceType::PortDevice(port_device) => {
                    let port_type = port_device.config.port_type;
                    let devices_per_port = port_device.port_devices.clone();

                    match port_type {
                        PCIePort::RootPort => cmdline.add_pcie_root_ports(devices_per_port)?,
                        PCIePort::SwitchPort => cmdline.add_pcie_switch_ports(devices_per_port)?,
                        _ => info!(sl!(), "no need to add {} ports", port_type),
                    }
                }
                DeviceType::VfioModern(vfio_dev) => {
                    // Snapshot parameters under the lock; release before doing cmdline work.
                    let (vfio_device_id, device_type, ap_sysfs_path, devices, iommufd, bus_port_id) = {
                        let vfio_device = vfio_dev.lock().await;
                        let vfio_device_id = vfio_device.device_id.clone();
                        let device_type = vfio_device.device.device_type.clone();
                        let ap_sysfs_path =
                            vfio_device.device.primary.sysfs_path.display().to_string();
                        // Legacy path: take devices from the IOMMU group.
                        // IOMMUFD path: iommu_group is None; fall back to
                        // VfioDevice::devices which holds the single cdev device.
                        let devices = vfio_device
                            .device
                            .iommu_group
                            .as_ref()
                            .map(|g| g.devices.clone())
                            .unwrap_or_else(|| vfio_device.device.devices.clone());
                        (
                            vfio_device_id,
                            device_type,
                            ap_sysfs_path,
                            devices,
                            vfio_device.device.iommufd.clone(),
                            vfio_device.config.bus_port_id.clone(),
                        )
                    };

                    if iommufd.is_some() && devices.iter().any(|dev| dev.vfio_cdev.is_none()) {
                        return Err(anyhow!("VFIO IOMMUFD group has a device without a cdev"));
                    }

                    if device_type != VfioDeviceType::MediatedAp && devices.len() > 8 {
                        return Err(anyhow!("VFIO group has more than 8 PCI functions"));
                    }

                    if device_type == VfioDeviceType::MediatedAp {
                        // s390x VFIO-AP: -device vfio-ap,sysfsdev=<path>
                        // No PCIe root port, no guest_pci_path.
                        // IOMMUFD cdev: pass /dev/iommu and the cdev as inherited fds,
                        // like vfio-pci.
                        let ap_fd_config = iommufd
                            .as_ref()
                            .zip(devices.first().and_then(|d| d.vfio_cdev.as_ref()))
                            .map(|(iommufd, cdev)| VfioDeviceFdConfig {
                                iommufd_dev: iommufd.iommufd_dev.clone(),
                                vfio_cdev: cdev.devnode.clone(),
                                qemu_device_id: format!("vfio-{vfio_device_id}-0"),
                            });
                        cmdline.add_vfio_ap_device(&ap_sysfs_path, ap_fd_config.as_ref())?;
                        info!(
                            sl!(),
                            "Completed VFIOModern AP coldplug for sysfsdev: {}", ap_sysfs_path
                        );
                    } else {
                        // PCI cold plug devices
                        for (index, dev) in devices.iter().enumerate() {
                            let host_bdf = dev.addr.to_string();

                            let mut vfio_cfg = VfioDeviceConfig::new(
                                host_bdf,
                                bus_port_id.1 as u16,
                                bus_port_id.1 + 1,
                            )
                            .with_vfio_bus(bus_port_id.0.clone())
                            .with_qdev_id(vfio_qdev_id(&vfio_device_id, index))
                            .with_root_port(index == 0)
                            .with_vfio_addr(if devices.len() > 1 {
                                format!("0x0.0x{:x}", index)
                            } else {
                                "0x0".to_string()
                            })
                            .with_vfio_multifunction(index == 0 && devices.len() > 1);
                            if let (Some(iommufd), Some(cdev)) =
                                (iommufd.as_ref(), dev.vfio_cdev.as_ref())
                            {
                                vfio_cfg = vfio_cfg.with_device_fds(
                                    &iommufd.iommufd_dev,
                                    &cdev.devnode,
                                    format!("vfio-{vfio_device_id}-{index}"),
                                );
                            }

                            cmdline.add_pcie_vfio_device(vfio_cfg)?;
                        }

                        // Write back guest PCI path
                        let pci_path =
                            PciPath::try_from(format!("{:02x}/00", bus_port_id.1).as_str())?;
                        {
                            let mut vfio_device = vfio_dev.lock().await;
                            vfio_device.config.guest_pci_path = Some(pci_path.clone());
                            vfio_device.device_options = devices
                                .iter()
                                .enumerate()
                                .map(|(index, device)| {
                                    format!("{}={:02x}/00.{:x}", device.addr, bus_port_id.1, index)
                                })
                                .collect();
                        }
                        info!(
                            sl!(),
                            "Completed VFIOModern coldplug with returned guest pci path: {:?}",
                            pci_path
                        );
                    }
                }
                _ => info!(sl!(), "qemu cmdline: unsupported device: {:?}", device),
            }
        }
        // To get access to the VM console for debugging, enable the following
        // line and replace its argument appropriately (open a terminal, run
        // `tty` in it to get its device file path and use it as the argument).
        //cmdline.add_serial_console("/dev/pts/23");

        // Add a console to the devices of the cmdline
        let console_socket_path = Path::new(&jailer_root).join("console.sock");
        cmdline.add_console(console_socket_path.to_str().unwrap())?;

        let qemu_args = cmdline.build().await?;
        info!(sl!(), "qemu args: {}", qemu_args.join(" "));
        let mut command = Command::new(&self.config.path);
        command.args(qemu_args);
        let ccw_subchannel = cmdline.take_ccw_subchannel();
        let block_fdsets = cmdline.take_block_fdsets();
        let has_memory_hotplug_region = cmdline.has_memory_hotplug_region();
        let memlock_limit = cmdline.requires_memlock().then(|| {
            memlock_limit_with_headroom(megs_to_bytes(self.config.memory_info.default_memory))
        });

        info!(sl!(), "qemu cmd: {:?}", command);

        let user: Option<RootlessUser> = if is_rootless() {
            Some(
                self.config
                    .security_info
                    .rootless_user
                    .clone()
                    .ok_or_else(|| {
                        std::io::Error::other("rootless user must be specified for rootless qemu")
                    })?,
            )
        } else {
            None
        };

        selinux::apply_exec_label(&mut command, self.config.effective_selinux_label(), "QEMU")?;

        // Move the QEMU child into its network namespace and set credentials.
        let netns = open_netns(&netns)?;
        unsafe {
            let _pre_exec = command.pre_exec(move || {
                if let Some(netns) = &netns {
                    enter_netns(netns)?;
                }
                if let Some(user) = &user {
                    if let Some(limit) = memlock_limit {
                        set_memlock_rlimit(limit)
                            .map_err(|err| io::Error::other(format!("{err:#}")))?;
                    }
                    set_process_credentials(user)
                        .map_err(|err| io::Error::other(format!("{err:#}")))?;
                }
                if let Some(jail) = &child_jail {
                    jail.enter()?;
                }

                Ok(())
            });
        }

        if let Some(user) = &self.vmm_user {
            user.inherit()?;
        }
        let spawned = command.stderr(Stdio::piped()).spawn();
        if let Some(user) = &self.vmm_user {
            user.inherited()?;
        }
        drop(command);
        let mut qemu_process = match (spawned, jail.and_then(std::sync::Arc::into_inner)) {
            (Ok(process), _) => process,
            (Err(error), Some(jail)) => return Err(error).context(jail.failure()),
            (Err(error), None) => return Err(error).context("spawn QEMU"),
        };
        self.qemu_pidfd = qemu_process
            .id()
            .and_then(|pid| match open_qemu_pidfd(pid) {
                Ok(pidfd) => Some(pidfd),
                Err(err) => {
                    warn!(sl!(), "could not open QEMU pidfd: {err:#}");
                    None
                }
            });
        // QEMU inherited its startup descriptors during spawn. Drop the
        // privileged shim's copies immediately; QEMU owns the fdsets from here.
        drop(cmdline);
        let stderr = qemu_process.stderr.take().unwrap();
        self.qemu_process = Mutex::new(Some(qemu_process));

        info!(sl!(), "qemu process started");

        let exit_notify: mpsc::Sender<()> = self
            .exit_notify
            .take()
            .ok_or_else(|| anyhow!("no exit notify"))?;

        // When hypervisor debug is enabled, output the kernel boot messages for debugging.
        if self.config.debug_info.enable_debug {
            tokio::spawn(async move {
                let stream_result = try_open_qemu_console(&console_socket_path).await;
                if let Ok(stream) = stream_result {
                    if let Err(err) = log_qemu_console(stream).await {
                        warn!(sl!(), "error logging qemu console: {:?}", err);
                    }
                }
            });
        }

        let qmp_socket_path = get_qmp_socket_path(self.id.as_str());

        let qmp = connect_qmp(&qmp_socket_path, self.qemu_pidfd.as_deref(), &stderr);
        tokio::spawn(log_qemu_stderr(stderr, exit_notify));

        match qmp {
            Ok(mut qmp) => {
                if let Some(subchannel) = ccw_subchannel {
                    qmp.set_ccw_subchannel(subchannel);
                }
                qmp.verify_block_fdsets(block_fdsets)?;
                // Setup virtio-mem device if enabled.  It requires a memory
                // hotplug region (maxmem) on the QEMU command line; that region
                // is not reserved for every configuration (e.g. on s390x the
                // shared memory-backend used with a virtio-blk-ccw rootfs zeroes
                // maxmem/slots, and static resource management sizes the VM
                // upfront).  Skip the setup in that case -- like other static
                // sizing arches (e.g. arm64) the guest simply runs with its
                // boot memory -- instead of failing VM start with
                // "the configuration is not prepared for memory devices".
                if self.config.memory_info.enable_virtio_mem {
                    if has_memory_hotplug_region {
                        qmp.setup_virtio_mem(
                            self.config.memory_info.default_memory,
                            self.config.memory_info.default_maxmemory,
                            &self.config.machine_info.machine_type,
                            self.config.shared_fs.shared_fs.as_deref(),
                        )
                        .context("Failed to setup virtio-mem during VM initialization")?;
                    } else {
                        info!(
                            sl!(),
                            "virtio-mem enabled but no memory hotplug region (maxmem) was reserved; skipping virtio-mem setup"
                        );
                    }
                }
                let bridge_count = self.config.device_info.default_bridges;
                if bridge_count > 0 {
                    qmp.init_pci_bridges(bridge_count);
                }
                // Nova Kata (ADR-044): the network devices of the command
                // line hold slots of the bridge; a hot-plug must find them
                // taken.
                let pins = self.network_pins();
                let mut index = 0;
                for device in &self.devices {
                    if let DeviceType::Network(network) = device {
                        let mac = network
                            .config
                            .guest_mac
                            .as_ref()
                            .map(|mac| format!("{mac:?}"))
                            .unwrap_or_default();
                        let (place, modern) = match pins.get(&mac) {
                            Some((bus, slot, modern)) => (Some((bus.clone(), *slot)), *modern),
                            None => (
                                boot_network_slot(&self.config, index),
                                !super::cmdline_generator::cold_plug_disables_modern(),
                            ),
                        };
                        if let Some((bridge, slot)) = place {
                            qmp.record_network_device(
                                &bridge,
                                slot,
                                &network.config.host_dev_name,
                                &mac,
                                modern,
                            );
                        }
                        index += 1;
                    }
                }
                // Nova Kata (ADR-052): a network device hot-plugged before
                // the transfer takes the place it had on the source, and
                // so does a disk (ADR-058).
                qmp.set_network_pins(pins);
                qmp.set_block_pins(
                    self.incoming
                        .as_ref()
                        .map(|incoming| incoming.block_places())
                        .unwrap_or_default(),
                );
                self.qmp = Some(qmp);
            }
            Err(e) => {
                error!(sl!(), "couldn't initialise QMP: {:?}", e);
                return Err(e);
            }
        }

        // Start the virtual machine by restoring it from a VM template if enabled.
        if self.config.vm_template.boot_from_template {
            self.boot_from_template()
                .await
                .context("boot from template")?;
            self.resume_vm().context("resume vm")?;
        }

        Ok(())
    }

    async fn boot_from_template(&mut self) -> Result<()> {
        let qmp = self
            .qmp
            .as_mut()
            .context("failed to get QMP connection for boot from template")?;

        qmp.set_ignore_shared_memory_capability()
            .context("failed to set ignore shared memory capability")?;

        let uri = format!("exec:cat {}", self.config.vm_template.device_state_path);

        qmp.execute_migration_incoming(&uri)
            .context("failed to execute migration incoming")?;

        self.wait_for_migration()
            .await
            .context("failed to wait for migration")?;

        info!(sl!(), "migration complete");

        Ok(())
    }

    pub async fn wait_for_migration(&mut self) -> Result<()> {
        // Ensure QMP is connected.
        if self.qmp.is_none() {
            return Err(anyhow!("QMP is not connected"));
        }

        let qmp = self
            .qmp
            .as_mut()
            .context("failed to get QMP connection for boot from template")?;

        // Helper to migrate_completed migration state from `query-migrate`.
        let migrate_completed = |st: Option<MigrationStatus>| -> Result<bool> {
            match st {
                Some(MigrationStatus::completed) => Ok(true), // done
                Some(MigrationStatus::failed) | Some(MigrationStatus::cancelled) => {
                    Err(anyhow!("migration ended early: {:?}", st))
                }
                _ => Ok(false), // still running / unknown
            }
        };

        // If already finished, just return Ok(()).
        let mi = qmp.execute_query_migrate().await?;
        match migrate_completed(mi.status) {
            Ok(true) => return Ok(()),
            Ok(false) => {
                info!(sl!(), "migration not yet completed, entering wait loop");
            }
            Err(e) => return Err(e),
        }

        // Overall timeout for migration.
        // Regarding why the timeout is set to 280ms and whether it should be adjusted, we need more empirical data.
        // For now, we will keep using the previous configuration.
        let timeout = Duration::from_millis(280);

        // Polling interval: start small, then back off to reduce load.
        let poll_interval = Duration::from_millis(20);

        // Deadline with a timeout.
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| anyhow!("timeout overflow"))?;

        loop {
            // Query migration status via QMP.
            let mi = qmp.execute_query_migrate().await?;
            match migrate_completed(mi.status) {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    info!(sl!(), "migration still not completed, continuing wait loop");
                }
                Err(e) => return Err(e),
            }

            // Stop waiting once we hit the timeout.
            let now = Instant::now();
            if now >= deadline {
                return Err(anyhow!("wait_for_migration timeout after {:?}", timeout));
            }

            // Sleep until next tick, but never beyond deadline
            sleep(poll_interval.min(deadline - now)).await;
        }
    }

    /// What QEMU is on the host (ADR-064): all it opens by a path.
    async fn prepare_jail(&self) -> Result<(VmmUser, VmmJail)> {
        let user = VmmUser::allocate(&self.id)?;
        let root = Path::new(&crate::utils::get_sandbox_path(&self.id)).join("vmm");
        let mut jail = VmmJail::new(&root, &user, &self.config.path)?;
        // The firmware and option ROMs of Kata's QEMU, found from its binary.
        if let Some(prefix) = Path::new(&self.config.path).parent().and_then(Path::parent) {
            let data = prefix.join("share/kata-qemu");
            if data.is_dir() {
                jail.add_read_only(&data.to_string_lossy())?;
            }
        }
        let boot = &self.config.boot_info;
        let files = [&boot.kernel, &boot.image, &boot.initrd, &boot.firmware];
        for file in files
            .iter()
            .copied()
            .chain(&self.config.machine_info.pflashes)
        {
            if !file.is_empty() {
                jail.add_read_only(file)?;
            }
        }
        let mut pins_memory = false;
        for device in &self.devices {
            if let DeviceType::VfioModern(vfio) = device {
                for host in &vfio.lock().await.device.devices {
                    if let DeviceAddress::Pci(address) = &host.addr {
                        jail.add_vfio(&address.to_string())?;
                        pins_memory = true;
                    }
                }
            }
        }
        if pins_memory {
            // All of the guest's memory, and the image it maps.
            jail.set_memlock(
                memlock_limit_with_headroom(megs_to_bytes(self.config.memory_info.default_memory))
                    .saturating_add(1 << 30),
            );
        }
        info!(sl!(), "QEMU's host user is {}", user.id());
        Ok((user, jail))
    }

    pub(crate) async fn stop_vm(&mut self) -> Result<()> {
        info!(sl!(), "Stopping QEMU VM");

        if let Some(pidfd) = &self.qemu_pidfd {
            let pidfd = pidfd.clone();
            info!(sl!(), "QemuInner::stop_vm(): signalling qemu through pidfd");
            return tokio::task::spawn_blocking(move || {
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        pidfd.as_raw_fd(),
                        libc::SIGKILL,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    )
                };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ESRCH) {
                        return Err(err).context("signal QEMU through pidfd");
                    }
                }
                Ok(())
            })
            .await
            .context("join QEMU signal task")?;
        }

        let mut qemu_process = self.qemu_process.lock().await;
        if let Some(qemu_process) = qemu_process.as_mut() {
            let is_qemu_running = qemu_process.id().is_some();
            if is_qemu_running {
                info!(sl!(), "QemuInner::stop_vm(): kill()'ing qemu");
                // The exit watcher owns reaping. Waiting here holds the QEMU
                // lock and can stall teardown when device reset delays exit.
                qemu_process.start_kill().map_err(anyhow::Error::from)
            } else {
                info!(
                    sl!(),
                    "QemuInner::stop_vm(): qemu process isn't running (likely stopped already)"
                );
                Ok(())
            }
        } else {
            Err(anyhow!("qemu process has not been started yet"))
        }
    }

    pub(crate) fn mark_exited(&self) {
        self.vm_exited
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Sandbox teardown runs only after the VMM exit is confirmed, which may
    /// come from the exit watcher, from the pidfd, or from a restored shim
    /// that never had a QMP connection.
    fn is_gone(&self) -> bool {
        qemu_is_gone(
            self.vm_exited.load(std::sync::atomic::Ordering::Acquire),
            self.qmp.is_some(),
            self.qemu_pidfd.as_deref(),
        )
    }

    pub(crate) async fn take_qemu_process(&self) -> Result<Child> {
        let mut qemu_process = self.qemu_process.lock().await;
        qemu_process
            .take()
            .ok_or_else(|| anyhow!("the process has been reaped"))
    }

    pub(crate) fn pause_vm(&mut self) -> Result<()> {
        let qmp = self.qmp.as_mut().ok_or(anyhow!("qmp not initialized"))?;
        qmp.qmp_stop().context("pause vm")
    }

    pub(crate) fn resume_vm(&mut self) -> Result<()> {
        // Nova Kata (ADR-052): a device exported for the source's copy is
        // the guest's alone once it runs.
        self.migration_exports_stop()
            .context("end the exports before the resume")?;
        let qmp = self.qmp.as_mut().ok_or(anyhow!("qmp not initialized"))?;
        qmp.qmp_cont().context("resume vm")
    }

    pub(crate) async fn save_vm(&mut self) -> Result<()> {
        let qmp = self.qmp.as_mut().ok_or(anyhow!("QMP not initialized"))?;

        if self.config.vm_template.boot_to_be_template {
            qmp.set_ignore_shared_memory_capability()
                .context("failed to set ignore shared memory capability")?;
        }

        let uri = format!("exec:cat >{}", self.config.vm_template.device_state_path);

        qmp.execute_migration(&uri)
            .context("failed to execute migration")?;

        self.wait_for_migration()
            .await
            .context("failed to wait for migration")?;

        info!(sl!(), "migration finished successfully");

        Ok(())
    }

    pub(crate) async fn get_agent_socket(&self) -> Result<String> {
        info!(sl!(), "QemuInner::get_agent_socket()");
        let guest_cid = match &self.get_agent_vsock_dev() {
            Some(device) => device.config.guest_cid,
            None => return Err(anyhow!("uninitialized agent vsock".to_owned())),
        };

        Ok(format!("{VSOCK_SCHEME}://{guest_cid}"))
    }

    pub(crate) async fn disconnect(&mut self) {
        info!(sl!(), "QemuInner::disconnect()");
        todo!()
    }

    pub(crate) async fn get_thread_ids(&mut self) -> Result<VcpuThreadIds> {
        info!(sl!(), "QemuInner::get_thread_ids()");

        Ok(self
            .qmp
            .as_mut()
            .and_then(|qmp| qmp.get_vcpu_thread_ids().ok())
            .unwrap_or_default())
    }

    pub(crate) async fn get_vmm_master_tid(&self) -> Result<u32> {
        info!(sl!(), "QemuInner::get_vmm_master_tid()");
        if let Some(qemu_process) = self.qemu_process.lock().await.as_ref() {
            if let Some(qemu_pid) = qemu_process.id() {
                info!(
                    sl!(),
                    "QemuInner::get_vmm_master_tid(): returning {}", qemu_pid
                );
                Ok(qemu_pid)
            } else {
                Err(anyhow!("QemuInner::get_vmm_master_tid(): qemu process isn't running (likely stopped already)"))
            }
        } else {
            Err(anyhow!("qemu process not running"))
        }
    }

    pub(crate) async fn get_ns_path(&self) -> Result<String> {
        info!(sl!(), "QemuInner::get_ns_path()");
        Ok(format!(
            "/proc/{}/task/{}/ns",
            std::process::id(),
            std::process::id()
        ))
    }

    pub(crate) async fn cleanup(&self) -> Result<()> {
        info!(sl!(), "QemuInner::cleanup()");
        let vm_path = [
            prefix_with_rootless_dir(KATA_PATH).as_str(),
            self.id.as_str(),
        ]
        .join("/");
        vm_cleanup(&self.config, &self.id, vm_path.as_str())
    }

    pub(crate) async fn resize_vcpu(
        &mut self,
        old_vcpus: u32,
        mut new_vcpus: u32,
    ) -> Result<(u32, u32)> {
        info!(
            sl!(),
            "QemuInner::resize_vcpu(): {} -> {}", old_vcpus, new_vcpus
        );

        // TODO The following sanity checks apparently have to be performed by
        // any hypervisor - wouldn't it make sense to move them to the caller?
        if new_vcpus == old_vcpus {
            return Ok((old_vcpus, new_vcpus));
        }

        if new_vcpus == 0 {
            return Err(anyhow!("resize to 0 vcpus requested"));
        }

        if new_vcpus > self.config.cpu_info.default_maxvcpus {
            warn!(
                sl!(),
                "Cannot allocate more vcpus than the max allowed number of vcpus. The maximum allowed amount of vcpus will be used instead.");
            new_vcpus = self.config.cpu_info.default_maxvcpus;
        }

        if let Some(ref mut qmp) = self.qmp {
            match new_vcpus.cmp(&old_vcpus) {
                Ordering::Greater => {
                    let hotplugged = qmp.hotplug_vcpus(new_vcpus - old_vcpus)?;
                    new_vcpus = old_vcpus + hotplugged;
                }
                Ordering::Less => {
                    let hotunplugged = qmp.hotunplug_vcpus(old_vcpus - new_vcpus)?;
                    new_vcpus = old_vcpus - hotunplugged;
                }
                Ordering::Equal => {}
            }
        }

        Ok((old_vcpus, new_vcpus))
    }

    pub(crate) async fn get_pids(&self) -> Result<Vec<u32>> {
        info!(sl!(), "QemuInner::get_pids()");
        todo!()
    }

    pub(crate) async fn check(&self) -> Result<()> {
        todo!()
    }

    pub(crate) async fn get_jailer_root(&self) -> Result<String> {
        let root_path = get_jailer_root(self.id.as_str());
        create_dir_all_with_inherit_owner(&root_path, 0o750)?;
        Ok(root_path)
    }

    pub(crate) async fn capabilities(&self) -> Result<Capabilities> {
        let mut caps = Capabilities::default();

        // Confidential Guest doesn't permit virtio-fs.
        let flags = if self.hypervisor_config().security_info.confidential_guest
            || self.hypervisor_config().shared_fs.shared_fs.is_none()
        {
            CapabilityBits::BlockDeviceSupport
                | CapabilityBits::BlockDeviceHotplugSupport
                | CapabilityBits::BlockDeviceDiscardSupport
                | CapabilityBits::NetworkDeviceHotplugSupport
        } else {
            CapabilityBits::BlockDeviceSupport
                | CapabilityBits::BlockDeviceHotplugSupport
                | CapabilityBits::BlockDeviceDiscardSupport
                | CapabilityBits::FsSharingSupport
                | CapabilityBits::NetworkDeviceHotplugSupport
        };
        caps.set(flags);

        Ok(caps)
    }

    pub fn set_hypervisor_config(&mut self, config: HypervisorConfig) {
        self.config = config;
    }

    pub fn hypervisor_config(&self) -> HypervisorConfig {
        info!(sl!(), "QemuInner::hypervisor_config()");
        self.config.clone()
    }

    pub(crate) async fn get_hypervisor_metrics(&self) -> Result<String> {
        warn!(sl!(), "Get Hypervisor Metrics: Not implemented");
        Ok(String::new())
    }

    pub(crate) fn set_capabilities(&mut self, flag: CapabilityBits) {
        let mut caps = Capabilities::default();

        caps.set(flag)
    }

    pub(crate) fn set_guest_memory_block_size(&mut self, size: u32) {
        if let Some(ref mut qmp) = self.qmp {
            info!(
                sl!(),
                "QemuInner::set_guest_memory_block_size(): block size set to {}", size
            );
            qmp.set_guest_memory_block_size(size.into());
        } else {
            warn!(
                sl!(),
                "QemuInner::set_guest_memory_block_size(): QMP not initialized"
            );
        }
    }

    pub(crate) fn guest_memory_block_size(&self) -> u32 {
        if let Some(qmp) = &self.qmp {
            qmp.guest_memory_block_size() as u32
        } else {
            warn!(
                sl!(),
                "QemuInner::guest_memory_block_size(): QMP not initialized"
            );
            0
        }
    }

    pub(crate) fn resize_memory(
        &mut self,
        mut new_total_mem_mb: u32,
    ) -> Result<(u32, MemoryConfig)> {
        info!(
            sl!(),
            "QemuInner::resize_memory(): asked to resize memory to {} MB", new_total_mem_mb
        );

        let qmp = match self.qmp {
            Some(ref mut qmp) => qmp,
            None => {
                warn!(sl!(), "QemuInner::resize_memory(): QMP not initialized");
                return Err(anyhow!("QMP not initialized"));
            }
        };

        let coldplugged_mem_mb = self.config.memory_info.default_memory;
        let coldplugged_mem = megs_to_bytes(coldplugged_mem_mb);
        let new_total_mem = megs_to_bytes(new_total_mem_mb);

        if new_total_mem < coldplugged_mem {
            warn!(sl!(), "asked to resize to {} M but that is less than cold-plugged memory size ({}), nothing to do",new_total_mem_mb,
                bytes_to_megs(coldplugged_mem));

            return Ok((coldplugged_mem_mb, MemoryConfig::default()));
        }

        let guest_mem_block_size = qmp.guest_memory_block_size();

        let mut new_hotplugged_mem = new_total_mem - coldplugged_mem;

        info!(
            sl!(),
            "new hotplugged mem before alignment: {} B ({} MB)",
            new_hotplugged_mem,
            bytes_to_megs(new_hotplugged_mem)
        );

        let is_unaligned =
            guest_mem_block_size != 0 && !new_hotplugged_mem.is_multiple_of(guest_mem_block_size);
        if is_unaligned {
            new_hotplugged_mem = new_hotplugged_mem
                .checked_next_multiple_of(guest_mem_block_size)
                .ok_or(anyhow!(format!(
                    "alignment of {} B to the block size of {} B failed",
                    new_hotplugged_mem, guest_mem_block_size
                )))?
        }
        let new_hotplugged_mem = new_hotplugged_mem;

        info!(
            sl!(),
            "new hotplugged mem after alignment: {} B ({} MB)",
            new_hotplugged_mem,
            bytes_to_megs(new_hotplugged_mem)
        );

        let max_total_mem = megs_to_bytes(self.config.memory_info.default_maxmemory);
        if coldplugged_mem + new_hotplugged_mem > max_total_mem {
            return Err(anyhow!(
                "requested memory ({} M) is greater than maximum allowed ({} M)",
                bytes_to_megs(coldplugged_mem + new_hotplugged_mem),
                bytes_to_megs(max_total_mem)
            ));
        }

        let cur_hotplugged_memory = qmp.hotplugged_memory_size()?;
        info!(
            sl!(),
            "hotplug memory {} -> {}", cur_hotplugged_memory, new_hotplugged_mem
        );

        match new_hotplugged_mem.cmp(&cur_hotplugged_memory) {
            Ordering::Greater => {
                info!(
                    sl!(),
                    "hotplugging {} B of memory",
                    new_hotplugged_mem - cur_hotplugged_memory
                );
                qmp.hotplug_memory(new_hotplugged_mem - cur_hotplugged_memory)
                    .context("qemu hotplug memory")?;
                info!(
                    sl!(),
                    "hotplugged memory after hotplugging: {}",
                    qmp.hotplugged_memory_size()?
                );

                new_total_mem_mb = bytes_to_megs(coldplugged_mem + new_hotplugged_mem);
            }
            Ordering::Less => {
                info!(
                    sl!(),
                    "hotunplugging {} B of memory",
                    cur_hotplugged_memory - new_hotplugged_mem
                );
                let res =
                    qmp.hotunplug_memory((cur_hotplugged_memory - new_hotplugged_mem).try_into()?);
                if let Err(err) = res {
                    info!(sl!(), "hotunplugging failed: {:?}", err);
                } else {
                    new_total_mem_mb = bytes_to_megs(coldplugged_mem + new_hotplugged_mem);
                }
                info!(
                    sl!(),
                    "hotplugged memory after hotunplugging: {}",
                    qmp.hotplugged_memory_size()?
                );
            }
            Ordering::Equal => info!(
                sl!(),
                "VM already has the requested amount of memory, nothing to do"
            ),
        }

        Ok((new_total_mem_mb, MemoryConfig::default()))
    }
}

const BPF_JIT_ENABLE_PATH: &str = "/proc/sys/net/core/bpf_jit_enable";

fn check_bpf_enabled(seccomp_sandbox: Option<&str>) {
    check_bpf_enabled_with(
        seccomp_sandbox,
        || fs::read_to_string(BPF_JIT_ENABLE_PATH),
        |message| warn!(sl!(), "{}", message),
    );
}

fn check_bpf_enabled_with<ReadStatus, LogWarning>(
    seccomp_sandbox: Option<&str>,
    read_status: ReadStatus,
    mut log_warning: LogWarning,
) where
    ReadStatus: FnOnce() -> io::Result<String>,
    LogWarning: FnMut(String),
{
    if seccomp_sandbox.unwrap_or_default().is_empty() {
        return;
    }

    let status = match read_status() {
        Ok(status) => status,
        Err(err) => {
            log_warning(format!("failed to get bpf_jit_enable status: {err}"));
            return;
        }
    };

    let enabled = match status.trim().parse::<i32>() {
        Ok(enabled) => enabled,
        Err(err) => {
            log_warning(format!(
                "failed to convert bpf_jit_enable status to integer: {err}"
            ));
            return;
        }
    };

    if enabled == 0 {
        log_warning(
            "bpf_jit_enable is disabled. It's recommended to turn on bpf_jit_enable to reduce the performance impact of QEMU seccomp sandbox."
                .to_string(),
        );
    }
}

fn memlock_limit_with_headroom(guest_memory: u64) -> u64 {
    guest_memory.saturating_add(guest_memory / MEMLOCK_HEADROOM_DIVISOR)
}

fn set_memlock_rlimit(memlock_limit: u64) -> Result<()> {
    let limit = libc::rlimit {
        rlim_cur: memlock_limit,
        rlim_max: memlock_limit,
    };
    let result = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("set RLIMIT_MEMLOCK failed");
    }
    Ok(())
}

async fn try_open_qemu_console(console_socket_path: &Path) -> Result<UnixStream> {
    const DEADLINE_SECS: u64 = 5;
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(DEADLINE_SECS))
        .ok_or_else(|| anyhow!("timeout overflow"))?;
    let console_stream = loop {
        match UnixStream::connect(console_socket_path.as_os_str()).await {
            Ok(stream) => break stream,
            Err(err) => {
                if Instant::now() >= deadline {
                    warn!(
                        sl!(),
                        "couldn't open qemu console at {:#?} in {} seconds: {}",
                        console_socket_path,
                        DEADLINE_SECS,
                        err
                    );
                    return Err(anyhow!("couldn't open qemu console: {err}"));
                }
                sleep(Duration::from_millis(50)).await;
            }
        };
    };
    Ok(console_stream)
}

async fn log_qemu_console(console: UnixStream) -> Result<()> {
    info!(sl!(), "starting reading qemu console");

    let stderr_reader = BufReader::new(console);
    let mut stderr_lines = stderr_reader.lines();

    while let Some(buffer) = stderr_lines
        .next_line()
        .await
        .context("next_line() failed on qemu console")?
    {
        info!(sl!(), "vm console: {:?}", buffer);
    }

    info!(sl!(), "finished reading qemu console");
    Ok(())
}

async fn log_qemu_stderr(stderr: ChildStderr, exit_notify: mpsc::Sender<()>) -> Result<()> {
    info!(sl!(), "starting reading qemu stderr");

    let mut stderr_reader = BufReader::new(stderr);
    let mut line = Vec::new();

    // Giving up on bytes that are not UTF-8 would close the pipe under a
    // QEMU that is still running, and the reading before this task may have
    // stopped in the middle of a character.
    while stderr_reader
        .read_until(b'\n', &mut line)
        .await
        .context("read_until() failed on qemu stderr")?
        > 0
    {
        let text = String::from_utf8_lossy(&line);
        info!(
            sl!(),
            "qemu stderr: {:?}",
            text.trim_end_matches(['\n', '\r'])
        );
        line.clear();
    }

    // Notfiy the waiter the process exit.
    let _ = exit_notify.try_send(());

    info!(sl!(), "finished reading qemu stderr");
    Ok(())
}

use crate::device::DeviceType;
use crate::vfio_device::{wait_until_released, VfioDeviceType};
use crate::VmmNotSpawned;

// device manager part of Hypervisor
impl QemuInner {
    pub(crate) async fn add_device(&mut self, mut device: DeviceType) -> Result<DeviceType> {
        info!(sl!(), "QemuInner::add_device() {}", device);
        let is_qemu_ready_to_hotplug = self.qmp.is_some();
        if is_qemu_ready_to_hotplug {
            // hypervisor is running already
            device = self.hotplug_device(device).await?;
        } else {
            // store the device to coldplug it later, on hypervisor launch
            self.devices.push(device.clone());
        }
        Ok(device)
    }

    pub(crate) async fn remove_device(&mut self, device: DeviceType) -> Result<()> {
        info!(sl!(), "QemuInner::remove_device() {} ", device);
        // Network devices cannot be hot-unplugged, but they go away with QEMU.
        if matches!(
            device,
            DeviceType::Network(_) | DeviceType::VhostUserNetwork(_)
        ) && self.is_gone()
        {
            return Ok(());
        }
        self.hotunplug_device(&device).await?;

        self.devices.retain(|d| match (d, &device) {
            (DeviceType::BlockModern(a), DeviceType::BlockModern(b)) => {
                !std::sync::Arc::ptr_eq(a, b)
            }
            (DeviceType::VfioModern(a), DeviceType::VfioModern(b)) => !std::sync::Arc::ptr_eq(a, b),
            _ => true,
        });

        Ok(())
    }

    /// See Hypervisor::clear_block_device().
    pub(crate) async fn clear_block_device(&mut self, device: DeviceType) -> Result<()> {
        let (Some(qmp), DeviceType::BlockModern(block_device)) = (&mut self.qmp, &device) else {
            return Ok(());
        };
        let index = block_device.lock().await.config.index;
        qmp.clear_block_device(&self.config.blockdev_info.block_device_driver, index)
    }

    async fn hotunplug_device(&mut self, device: &DeviceType) -> Result<()> {
        let qmp = match self.qmp {
            Some(ref mut qmp) => qmp,
            None => return Err(anyhow!("QMP not initialized")),
        };

        match device {
            DeviceType::BlockModern(ref block_device) => {
                let (index, driver) = {
                    let cfg = &block_device.lock().await.config;
                    (
                        cfg.index,
                        self.config.blockdev_info.block_device_driver.clone(),
                    )
                };
                qmp.hotunplug_block_device(&driver, index)
                    .context("hotunplug block device")?;
            }
            DeviceType::VfioModern(ref vfio_device) => {
                let (hostdev_id, device_count) = {
                    let vfio = vfio_device.lock().await;
                    (vfio.device_id.clone(), vfio.device.devices.len().max(1))
                };
                for index in (0..device_count).rev() {
                    let qdev_id = vfio_qdev_id(&hostdev_id, index);
                    qmp.hotunplug_vfio_device(&qdev_id)
                        .with_context(|| format!("hotunplug VFIO device {qdev_id}"))?;
                }
            }
            DeviceType::Network(_)
            | DeviceType::VhostUserBlk(_)
            | DeviceType::VhostUserNetwork(_)
            | DeviceType::ShareFs(_)
            | DeviceType::HybridVsock(_)
            | DeviceType::Vsock(_)
            | DeviceType::Protection(_)
            | DeviceType::PortDevice(_) => {
                return Err(anyhow!("hotunplug for {} is currently unsupported", device));
            }
        }
        Ok(())
    }

    async fn hotplug_device(&mut self, device: DeviceType) -> Result<DeviceType> {
        let qmp = match self.qmp {
            Some(ref mut qmp) => qmp,
            None => return Err(anyhow!("QMP not initialized")),
        };

        match device {
            DeviceType::Network(mut network_device) => {
                let (netdev, virtio_net_device) = get_network_device(
                    &self.config,
                    &network_device.config.host_dev_name,
                    network_device.config.guest_mac.clone().unwrap(),
                    &mut None,
                    network_device.config.queue_num.max(1) as u32,
                )?;
                qmp.hotplug_network_device(&netdev, &virtio_net_device)?;

                // On s390x the NIC is plugged onto the virtual channel subsystem
                // (virtio-net-ccw) and has no PCI address, so the PCI-path lookup
                // below does not apply.  The agent matches the CCW interface via
                // its uevent instead; forcing a PCI-path resolution here would
                // fail and abort the whole NIC attach (breaking guest networking).
                if !uses_native_ccw_bus() {
                    let frontend_id = format!("frontend-{}", virtio_net_device.get_netdev_id());
                    let pci_path = qmp
                        .get_device_by_qdev_id(&frontend_id)
                        .context("get network device pci path")?;
                    network_device.config.pci_path = Some(pci_path);
                }

                return Ok(DeviceType::Network(network_device));
            }
            DeviceType::BlockModern(ref block_device) => {
                info!(sl!(), "Starting QMP hotplug for BlockModern device");

                // First, snapshot parameters within the lock.
                // Do not hold the lock across the 'await' point of the hotplug operation to avoid blocking.
                let (
                    index,
                    path_on_host,
                    aio,
                    is_direct,
                    is_readonly,
                    no_drop,
                    source,
                    discard_unmap,
                    driver,
                    logical_sector_size,
                    physical_sector_size,
                    io_limits,
                    serial_override,
                ) = {
                    let cfg = &block_device.lock().await.config;
                    (
                        cfg.index,
                        cfg.path_on_host.clone(),
                        cfg.blkdev_aio.to_string(),
                        Some(
                            cfg.is_direct
                                .unwrap_or(self.config.blockdev_info.block_device_cache_direct),
                        ),
                        cfg.is_readonly,
                        cfg.no_drop,
                        cfg.source.clone(),
                        cfg.discard_unmap,
                        self.config.blockdev_info.block_device_driver.clone(),
                        cfg.logical_sector_size,
                        cfg.physical_sector_size,
                        cfg.io_limits,
                        cfg.serial_override.clone(),
                    )
                };

                // Determine iothread for hotplugged virtio-blk-pci devices.
                // Only attach iothread when:
                // 1. enable_iothreads is true
                // 2. indep_iothreads > 0
                // 3. block driver is virtio-blk-pci
                // 4. TODO: for more complex cases
                let iothread = if self.config.enable_iothreads
                    && self.config.indep_iothreads > 0
                    && driver == VIRTIO_BLK_PCI
                {
                    // Use the first independent iothread (indep_iothread_0)
                    Some("indep_iothread_0")
                } else {
                    None
                };

                // Second, execute the asynchronous hotplug without holding the lock.
                let (pci_path, addr_str) = qmp
                    .hotplug_block_device(
                        &driver,
                        index,
                        &path_on_host,
                        &aio,
                        is_direct,
                        is_readonly,
                        no_drop,
                        discard_unmap,
                        logical_sector_size,
                        physical_sector_size,
                        &source,
                        iothread,
                        io_limits.as_ref(),
                        Some(serial_override.as_str()),
                    )
                    .context("hotplug block device")?;

                // Third, re-acquire the lock to write back results.
                {
                    let mut dev = block_device.lock().await;
                    let cfg = &mut dev.config;
                    if let Some(p) = pci_path {
                        cfg.pci_path = Some(p);
                    }
                    if let Some(addr) = addr_str {
                        if driver == VIRTIO_BLK_CCW {
                            cfg.ccw_addr = Some(addr);
                        } else {
                            cfg.scsi_addr = Some(addr);
                        }
                    }
                    info!(sl!(), "Completed BlockModern hotplug: {:?}", &cfg);
                }
                return Ok(DeviceType::BlockModern(block_device.clone()));
            }
            DeviceType::VfioModern(ref vfiodev) => {
                // Snapshot VFIO parameters inside the lock.
                let (hostdev_id, device_type, sysfs_path, address, driver_type, bus) = {
                    let vfio_device = vfiodev.lock().await;
                    let hostdev_id = vfio_device.device_id.clone();
                    let device = &vfio_device.device;
                    let device_type = device.device_type.clone();

                    let sysfs_path = device.primary.sysfs_path.display().to_string();

                    // For AP devices there is no IOMMU group or BDF; use empty strings.
                    let (address, driver_type, bus) = if device_type == VfioDeviceType::MediatedAp {
                        (String::new(), "vfio-ap".to_string(), String::new())
                    } else {
                        // Legacy path: primary comes from the IOMMU group.
                        // IOMMUFD path: iommu_group is None; use VfioDevice::primary
                        // which is the single device returned by discover_vfio_device.
                        // FIXME: multi-function group support tracked in #11292.
                        let primary_device = device
                            .iommu_group
                            .as_ref()
                            .map(|g| g.primary.clone())
                            .unwrap_or_else(|| device.primary.clone());

                        info!(
                            sl!(),
                            "QMP hotplug VFIO primary_device address: {:?}", &primary_device.addr
                        );

                        let driver_type = primary_device
                            .driver
                            .clone()
                            .ok_or_else(|| anyhow!("Driver type missing for primary device"))?;
                        let address = format!("{}", primary_device.addr);
                        let bus = vfio_device.config.bus_port_id.0.clone();
                        (address, driver_type, bus)
                    };

                    (
                        hostdev_id,
                        device_type,
                        sysfs_path,
                        address,
                        driver_type,
                        bus,
                    )
                };

                // Execute hotplug outside the lock.
                let guest_pci_path = qmp.hotplug_vfio_device(
                    &hostdev_id,
                    &sysfs_path,
                    &address,
                    &driver_type,
                    &bus,
                )?;

                // Write the resulting Guest PCI Path back within the lock (PCI only).
                {
                    let mut vfio_device = vfiodev.lock().await;
                    if device_type != VfioDeviceType::MediatedAp {
                        if let Some(pci_path) = guest_pci_path {
                            vfio_device.config.guest_pci_path = Some(pci_path.clone());
                            vfio_device.device_options =
                                vec![format!("{}={}", vfio_device.device.primary.addr, pci_path)];
                        }
                    }
                    info!(
                        sl!(),
                        "Completed VFIOModern hotplug for device ID: {}", hostdev_id
                    );
                }
            }
            _ => info!(
                sl!(),
                "Hotplugging for {:#?} is currently unsupported", device
            ),
        }
        Ok(device)
    }
}

// private helpers
impl QemuInner {
    fn get_agent_vsock_dev(&self) -> Option<&VsockDevice> {
        self.devices.iter().find_map(|dev| {
            if let DeviceType::Vsock(vsock_dev) = dev {
                Some(vsock_dev)
            } else {
                None
            }
        })
    }

    pub(crate) async fn update_device(&mut self, device: DeviceType) -> Result<()> {
        info!(sl!(), "QemuInner::update_device() {:?}", &device);

        if let DeviceType::BlockModern(block) = &device {
            // The one thing that can change under a plugged block device is
            // its size.
            let (index, path) = {
                let block = block.lock().await;
                (block.config.index, block.config.path_on_host.clone())
            };
            let size = block_size_on_host(&path)?;
            return self
                .qmp
                .as_mut()
                .ok_or_else(|| anyhow!("QMP not initialised; cannot resize {path}"))?
                .resize_block_device(index, size);
        }

        Ok(())
    }

    /// Resolve the in-guest PCIe path for a cold-plugged physical-endpoint VF
    /// via QMP query-pci. Must be called after the VM has started and QMP is
    /// initialised. This is the runtime-rs pair of the Go runtime's
    /// `ResolveColdPlugVFIOGuestPciPaths` / `qomGetPciPath` call.
    pub(crate) fn resolve_vfio_device_pci_path(&mut self, hostdev_id: &str) -> Result<PciPath> {
        let qmp = self.qmp.as_mut().ok_or_else(|| {
            anyhow!(
                "QMP not initialised; cannot resolve PCI path for {}",
                hostdev_id
            )
        })?;
        qmp.get_device_by_qdev_id(hostdev_id)
    }
}

#[async_trait]
impl Persist for QemuInner {
    type State = HypervisorState;
    type ConstructorArgs = mpsc::Sender<()>;

    /// Save a state of hypervisor
    async fn save(&self) -> Result<Self::State> {
        Ok(HypervisorState {
            hypervisor_type: HYPERVISOR_QEMU.to_string(),
            id: self.id.clone(),
            config: self.hypervisor_config(),
            ..Default::default()
        })
    }

    /// Restore hypervisor
    async fn restore(exit_notify: mpsc::Sender<()>, hypervisor_state: Self::State) -> Result<Self> {
        Ok(QemuInner {
            id: hypervisor_state.id,
            qemu_process: Mutex::new(None),
            qemu_pidfd: None,
            vm_exited: std::sync::atomic::AtomicBool::new(false),
            qmp: None,
            config: hypervisor_state.config,
            devices: Vec::new(),
            netns: None,

            exit_notify: Some(exit_notify),
            incoming: None,
            copy: None,
            exports: Vec::new(),
            nbd_socket: None,
            vmm_user: None,
            disk_synced: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::time::Duration;

    use super::*;
    use crate::qemu::Qemu;
    use crate::Hypervisor;
    use rstest::rstest;

    #[tokio::test]
    async fn a_qemu_that_exits_before_qmp_is_ready_is_reported_at_once() {
        let mut qemu = Command::new("sh")
            .args([
                "-c",
                "sleep 5 & head -c 200000 /dev/zero >&2; echo; echo no such device >&2; exit 3",
            ])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pidfd = open_qemu_pidfd(qemu.id().unwrap()).unwrap();
        let stderr = qemu.stderr.take().unwrap();

        let started = std::time::Instant::now();
        let err = connect_qmp("/nonexistent/qmp.sock", Some(&pidfd), &stderr).unwrap_err();

        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(format!("{err:#}").contains("no such device"), "{}", err);
        assert!(qemu.id().is_some(), "QEMU was reaped");
    }

    #[tokio::test]
    async fn a_qemu_that_exits_without_a_word_still_gets_a_reason() {
        let mut qemu = Command::new("true").stderr(Stdio::piped()).spawn().unwrap();
        let pidfd = open_qemu_pidfd(qemu.id().unwrap()).unwrap();
        let stderr = qemu.stderr.take().unwrap();

        let err = connect_qmp("/nonexistent/qmp.sock", Some(&pidfd), &stderr).unwrap_err();

        assert!(format!("{err:#}").ends_with(NO_STDERR_OUTPUT), "{}", err);
    }

    #[tokio::test]
    async fn stderr_that_is_not_utf8_does_not_stop_the_logger() {
        let mut qemu = Command::new("sh")
            .args(["-c", r"printf '\251\n' >&2; echo still running >&2"])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (exit_notify, mut exited) = mpsc::channel(1);

        log_qemu_stderr(qemu.stderr.take().unwrap(), exit_notify)
            .await
            .unwrap();

        assert!(exited.try_recv().is_ok());
    }

    #[rstest]
    #[case::success("exit 0", 0)]
    #[case::failure("exit 23", 23)]
    #[case::sigkill("kill -KILL $$", 137)]
    #[case::sigterm("kill -TERM $$", 143)]
    #[tokio::test]
    async fn wait_vm_reports_exit_status(#[case] script: &str, #[case] expected: i32) {
        let qemu = Qemu::new();
        let mut inner = qemu.inner.write().await;
        let child = Command::new("sh")
            .args(["-c", script])
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        *inner.qemu_process.lock().await = Some(child);
        let notify = inner.exit_notify.take().unwrap();
        drop(inner);
        notify.send(()).await.unwrap();
        drop(notify);

        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), qemu.wait_vm())
                .await
                .expect("wait_vm must report the child exit")
                .unwrap(),
            expected
        );
        assert_eq!(qemu.wait_vm().await.unwrap(), expected);
    }

    #[tokio::test]
    async fn network_removal_without_qemu_does_not_hotunplug() {
        let (exit_notify, _exit_waiter) = mpsc::channel(1);
        let mut qemu = QemuInner::new(exit_notify);

        qemu.remove_device(DeviceType::Network(crate::NetworkDevice::default()))
            .await
            .unwrap();
        qemu.remove_device(DeviceType::VhostUserNetwork(
            crate::VhostUserNetDevice::default(),
        ))
        .await
        .unwrap();
    }

    #[test]
    fn qemu_is_gone_once_it_exits_even_without_the_watcher() {
        assert!(!qemu_is_gone(false, true, None));
        assert!(qemu_is_gone(true, true, None));
        assert!(qemu_is_gone(false, false, None));

        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pidfd = open_qemu_pidfd(child.id()).unwrap();
        assert!(!qemu_is_gone(false, true, Some(&pidfd)));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(qemu_is_gone(false, true, Some(&pidfd)));
    }

    #[tokio::test]
    async fn stop_leaves_qemu_child_for_exit_watcher_to_reap() {
        let (exit_notify, _exit_waiter) = mpsc::channel(1);
        let mut qemu = QemuInner::new(exit_notify);
        let child = Command::new("sleep").arg("60").spawn().unwrap();
        let pid = child.id().unwrap() as libc::pid_t;
        *qemu.qemu_process.lock().await = Some(child);

        tokio::time::timeout(Duration::from_secs(2), qemu.stop_vm())
            .await
            .expect("stop must only send the signal")
            .unwrap();

        // waitid with WNOWAIT observes the zombie without reaping it. If
        // stop_vm awaited Child::kill(), the exit watcher would lose ownership.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
                let rc = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        pid as libc::id_t,
                        &mut info,
                        libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
                    )
                };
                assert_eq!(rc, 0, "child was reaped by stop_vm");
                if unsafe { info.si_pid() } == pid {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("child did not exit");

        let mut child = qemu.take_qemu_process().await.unwrap();
        assert_eq!(child.wait().await.unwrap().code().unwrap_or(0), 0);
    }

    #[tokio::test]
    async fn watcher_wait_does_not_block_qemu_stop() {
        let qemu = Arc::new(Qemu::new());
        let mut inner = qemu.inner.write().await;
        let child = Command::new("sleep").arg("60").spawn().unwrap();
        inner.qemu_pidfd = Some(open_qemu_pidfd(child.id().unwrap()).unwrap());
        *inner.qemu_process.lock().await = Some(child);
        let notify = inner.exit_notify.take().unwrap();
        drop(inner);

        let waiting_qemu = qemu.clone();
        let waiter = tokio::spawn(async move { waiting_qemu.wait_vm().await });
        notify.send(()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let inner = qemu.inner.read().await;
                let taken = inner.qemu_process.lock().await.is_none();
                if taken {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("exit watcher did not take the QEMU child");

        tokio::time::timeout(Duration::from_secs(2), qemu.stop_vm())
            .await
            .expect("stop blocked behind exit watcher")
            .unwrap();
        assert_eq!(waiter.await.unwrap().unwrap(), 137);
    }

    #[tokio::test]
    async fn test_network_device_hotplug_capability() {
        let (exit_notify, _exit_waiter) = mpsc::channel(1);
        let qemu = QemuInner::new(exit_notify);

        assert!(qemu
            .capabilities()
            .await
            .unwrap()
            .is_network_device_hotplug_supported());
    }

    #[test]
    fn test_memlock_limit_adds_headroom() {
        assert_eq!(memlock_limit_with_headroom(10 * 1024), 11 * 1024);
        assert_eq!(memlock_limit_with_headroom(u64::MAX), u64::MAX);
    }

    #[tokio::test]
    async fn test_unsupported_hypervisor_metrics_are_empty() {
        let (exit_notify, _exit_waiter) = mpsc::channel(1);
        let qemu = QemuInner::new(exit_notify);

        for _ in 0..3 {
            assert_eq!(qemu.get_hypervisor_metrics().await.unwrap(), "");
        }
    }

    #[rstest]
    #[case::seccomp_sandbox_unset(None, Err(io::ErrorKind::NotFound), false, None)]
    #[case::seccomp_sandbox_empty(Some(""), Err(io::ErrorKind::NotFound), false, None)]
    #[case::read_failure(
        Some("on"),
        Err(io::ErrorKind::NotFound),
        true,
        Some("failed to get bpf_jit_enable status")
    )]
    #[case::parse_failure(
        Some("on"),
        Ok("invalid"),
        true,
        Some("failed to convert bpf_jit_enable status to integer")
    )]
    #[case::disabled(Some("on"), Ok("0\n"), true, Some("bpf_jit_enable is disabled"))]
    #[case::enabled(Some("on"), Ok("1\n"), true, None)]
    fn test_bpf_jit_check_warnings(
        #[case] seccomp_sandbox: Option<&str>,
        #[case] read_result: Result<&str, io::ErrorKind>,
        #[case] expect_read: bool,
        #[case] expected_warning: Option<&str>,
    ) {
        let read_called = Cell::new(false);
        let warnings = RefCell::new(Vec::new());
        check_bpf_enabled_with(
            seccomp_sandbox,
            || {
                read_called.set(true);
                read_result
                    .map(str::to_owned)
                    .map_err(|kind| io::Error::new(kind, "injected"))
            },
            |warning| warnings.borrow_mut().push(warning),
        );

        assert_eq!(read_called.get(), expect_read);

        let warnings = warnings.borrow();
        match expected_warning {
            Some(expected) => {
                assert_eq!(warnings.len(), 1);
                assert!(warnings[0].contains(expected));
            }
            None => assert!(warnings.is_empty()),
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
// Included in qemu::inner on the pinned runtime-rs source.

fn validate_growth_device(device: &crate::BlockDeviceModern) -> Result<()> {
    // A structured VMDK layout means a composed, non-raw source (Kata 4.2.0).
    if device.device_id.is_empty()
        || device.attach_count != 1
        || device.config.is_readonly
        || device.config.source != crate::virtio_blk_modern::BlockSourceFormat::Raw
        || device.config.major < 0
        || device.config.minor < 0
    {
        return Err(anyhow!(
            "block growth requires one attached writable raw device with known identity"
        ));
    }
    Ok(())
}

nix::ioctl_read!(growth_block_size, 0x12, 114, u64);

impl QemuInner {
    // Nova Kata (ADR-044). The device is one hotplug_device added, or one of
    // the command line, which carries the same names.
    pub(crate) async fn remove_network_device(
        &mut self,
        device: crate::NetworkDevice,
    ) -> Result<()> {
        info!(
            sl!(),
            "QemuInner::remove_network_device() {}", device.config.host_dev_name
        );
        self.qmp
            .as_mut()
            .context("network removal requires connected QMP")?
            .hotunplug_network_device(&device.config.host_dev_name)?;
        self.devices.retain(|d| {
            !matches!(d, DeviceType::Network(n)
                if n.config.host_dev_name == device.config.host_dev_name)
        });
        Ok(())
    }

    pub(crate) async fn grow_block_device(
        &mut self,
        device: DeviceType,
        requested: u64,
    ) -> Result<()> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
        let DeviceType::BlockModern(shared) = device else {
            return Err(anyhow!("block growth unsupported for this device type"));
        };
        let device = shared.lock().await;
        validate_growth_device(&device)?;
        // Keep the native block handle locked and the verified descriptor alive
        // through the QMP operation. Never remap or resize the storage backend.
        let source = &device.config.path_on_host;
        let file = std::fs::OpenOptions::new()
            .read(true)
            // The path is the gateway's stable alias of the mapping, a link:
            // the device is held to its identity by its numbers below.
            .custom_flags(libc::O_CLOEXEC)
            .open(source)?;
        let metadata = file.metadata()?;
        if !metadata.file_type().is_block_device()
            || libc::major(metadata.rdev()) as i64 != device.config.major
            || libc::minor(metadata.rdev()) as i64 != device.config.minor
        {
            return Err(anyhow!("block growth host device identity changed"));
        }
        let mut host_bytes = 0_u64;
        unsafe { growth_block_size(file.as_raw_fd(), &mut host_bytes) }
            .context("read owned host block capacity")?;
        let qemu_pid = self.get_vmm_master_tid().await?;
        self.qmp
            .as_mut()
            .context("block growth requires connected QMP")?
            .grow_block_device(
                device.config.index,
                qemu_pid,
                device.config.major,
                device.config.minor,
                host_bytes,
                requested,
            )
    }
}

#[cfg(test)]
mod nova_block_growth_device_tests {
    use super::*;

    fn attached() -> crate::BlockDeviceModern {
        crate::BlockDeviceModern {
            device_id: "owned".into(),
            attach_count: 1,
            config: crate::BlockConfigModern {
                major: 252,
                minor: 1,
                ..Default::default()
            },
        }
    }

    #[test]
    fn only_exclusive_attached_raw_writable_device_is_admitted() {
        assert!(validate_growth_device(&attached()).is_ok());
        for count in [0, 2, u64::MAX] {
            let mut device = attached();
            device.attach_count = count;
            assert!(validate_growth_device(&device).is_err());
        }
        let mut device = attached();
        device.config.is_readonly = true;
        assert!(validate_growth_device(&device).is_err());
        let mut device = attached();
        device.config.source =
            crate::virtio_blk_modern::BlockSourceFormat::Vmdk(Default::default());
        assert!(validate_growth_device(&device).is_err());
    }

    #[test]
    fn missing_device_identity_is_refused() {
        let mut device = attached();
        device.device_id.clear();
        assert!(validate_growth_device(&device).is_err());
        let mut device = attached();
        device.config.major = -1;
        assert!(validate_growth_device(&device).is_err());
        let mut device = attached();
        device.config.minor = -1;
        assert!(validate_growth_device(&device).is_err());
    }
}
