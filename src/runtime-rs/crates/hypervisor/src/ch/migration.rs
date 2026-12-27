// Copyright 2026 OpenStack Nova Kata contributors
// SPDX-License-Identifier: Apache-2.0

//! Nova Kata (ADR-052): live migration under Cloud Hypervisor.
//!
//! Cloud Hypervisor sends or receives a VM over one connection. The API call
//! to receive answers when the transfer ends, the one to send when it has
//! begun; neither tells the progress. The VMM runs in the sandbox's network namespace, which has
//! no route to the migration network, and takes `unix:` URLs: the shim,
//! in the host's namespace, connects (source) or accepts (destination) the
//! TCP side and bridges it to a unix socket of the sandbox, which the VMM
//! connects to or listens on. The bridge reads the protocol's frames as
//! they pass: the destination's acknowledgement of `Complete` says that it
//! holds the VM. A cancel drops the bridge; the VMM reads a failed transfer
//! and gives its VM back.
//!
//! One writer: once `Complete` has passed the destination may run the VM, so
//! a cancel comes too late, and without an answer nobody here can tell. The
//! VMM then keeps its VM paused, and the end is told as undecided.

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use ch_config::ch_api::{
    cloud_hypervisor_vm_cancel_migration_on, cloud_hypervisor_vm_info_on,
    cloud_hypervisor_vm_receive_migration_on, cloud_hypervisor_vm_resume_on,
    cloud_hypervisor_vm_send_migration_on, VmReceiveMigrationData, VmSendMigrationData,
};
use ch_config::State;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::task::{AbortHandle, JoinHandle};

use super::inner::CloudHypervisorInner;
use super::utils::{get_api_socket_path, get_vmm_socket_dir};
use crate::migration::{tcp_address, MigrateIn, MigrationParams, MigrationProgress, NetworkPin};
use crate::vmm_jail::{VmmSocket, VmmUser};
use crate::VmmState;

/// The protocol's frames (cloud-hypervisor vm-migration/src/protocol.rs):
/// a 16-byte header, `command` or `status` as a u16, then the payload's
/// length as a u64 at offset 8; the payload follows. That of `Memory` is a
/// table of ranges, each an address and a length as u64; what is in them
/// follows the table, and the length in the header does not count it.
const HEADER: usize = 16;
const RANGE: usize = 16;
const COMMAND_MEMORY: u16 = 4;
const COMMAND_COMPLETE: u16 = 5;
/// The same for a VM that was paused when it was sent.
const COMMAND_COMPLETE_PAUSED: u16 = 8;
const STATUS_OK: u16 = 1;

pub(crate) const OUT_SOCKET: &str = "migrate-out.sock";
pub(crate) const IN_SOCKET: &str = "migrate-in.sock";
/// The downtime aimed for when Nova names none, Cloud Hypervisor's own default.
const DEFAULT_DOWNTIME_MS: NonZeroU64 = NonZeroU64::new(300).unwrap();
/// How long a transfer lasts is Nova's to decide, which cancels it or forces
/// its end. The VMM's own limit only has to come later.
const TRANSFER_TIMEOUT_S: NonZeroU64 = NonZeroU64::new(7 * 24 * 3600).unwrap();
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(600);
const VMM_LISTEN_TIMEOUT: Duration = Duration::from_secs(10);
const VMM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the VMM may take to give its VM back after a failed transfer.
const VMM_SETTLE_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) fn socket_path(id: &str, name: &str) -> PathBuf {
    PathBuf::from(get_vmm_socket_dir(id)).join(name)
}

#[derive(Debug, Default)]
pub(crate) struct TransferState {
    /// `active`, `completed`, `failed` or `cancelled`.
    pub status: String,
    pub error: String,
    pub cancel_requested: bool,
    /// The last command the source sent.
    last_command: u16,
    /// The destination answered `Complete` with Ok: it holds the VM.
    pub complete_acknowledged: bool,
    /// `Complete` was passed on, and no answer came: the destination may
    /// hold the VM.
    complete_unanswered: bool,
    /// Told as such: see MigrationProgress.
    undecided: bool,
    pub bytes: u64,
}

pub(crate) type Transfer = Arc<Mutex<TransferState>>;

pub(crate) fn new_transfer() -> Transfer {
    Arc::new(Mutex::new(TransferState {
        status: "active".to_string(),
        ..Default::default()
    }))
}

pub(crate) fn progress(transfer: &Transfer) -> MigrationProgress {
    let state = transfer.lock().unwrap_or_else(|e| e.into_inner());
    MigrationProgress {
        status: state.status.clone(),
        transferred: state.bytes,
        error: state.error.clone(),
        undecided: state.undecided,
        ..Default::default()
    }
}

fn set_status(transfer: &Transfer, status: &str, error: String) {
    let mut state = transfer.lock().unwrap_or_else(|e| e.into_inner());
    if state.status != "active" {
        return;
    }
    state.status = status.to_string();
    state.error = error;
}

/// The frames of one direction, read as the bytes pass.
#[derive(Default)]
struct Frames {
    /// The part of a header or range that was read.
    partial: Vec<u8>,
    /// What is left of a table of ranges.
    table_left: u64,
    /// What the ranges read so far have in them.
    contents: u64,
    payload_left: u64,
}

impl Frames {
    /// Fails when the data must not be passed on: a cancel came before the
    /// `Complete` in it.
    fn feed(&mut self, mut data: &[u8], requests: bool, transfer: &Transfer) -> Result<()> {
        while !data.is_empty() {
            if self.payload_left > 0 {
                let skip = (data.len() as u64).min(self.payload_left) as usize;
                self.payload_left -= skip as u64;
                data = &data[skip..];
                continue;
            }
            // A header, or a range of the table: both are 16 bytes.
            let take = (HEADER - self.partial.len()).min(data.len());
            self.partial.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.partial.len() < HEADER {
                return Ok(());
            }
            let word = u16::from_le_bytes([self.partial[0], self.partial[1]]);
            let mut length = [0u8; 8];
            length.copy_from_slice(&self.partial[8..16]);
            let length = u64::from_le_bytes(length);
            self.partial.clear();
            if self.table_left > 0 {
                self.table_left = self.table_left.saturating_sub(RANGE as u64);
                self.contents = self.contents.saturating_add(length);
                if self.table_left == 0 {
                    self.payload_left = std::mem::take(&mut self.contents);
                }
                continue;
            }
            if requests && word == COMMAND_MEMORY {
                self.table_left = length;
            } else {
                self.payload_left = length;
            }
            let mut state = transfer.lock().unwrap_or_else(|e| e.into_inner());
            let completes = |word| [COMMAND_COMPLETE, COMMAND_COMPLETE_PAUSED].contains(&word);
            if requests {
                if completes(word) {
                    if state.cancel_requested {
                        return Err(anyhow!("the migration was cancelled"));
                    }
                    state.complete_unanswered = true;
                }
                state.last_command = word;
            } else if completes(state.last_command) {
                state.complete_unanswered = false;
                state.complete_acknowledged = word == STATUS_OK;
            }
        }
        Ok(())
    }
}

/// Copy one direction. The requests carry the VM; `max_bandwidth` bytes a
/// second, when not 0, paces them: Cloud Hypervisor has no limit of its
/// own, and Nova's is kept here.
async fn pump<R, W>(
    mut from: R,
    mut to: W,
    requests: bool,
    transfer: Transfer,
    max_bandwidth: u64,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; 256 * 1024];
    let mut frames = Frames::default();
    let began = tokio::time::Instant::now();
    let mut sent: u64 = 0;
    loop {
        let n = from.read(&mut buffer).await.context("read")?;
        if n == 0 {
            let _ = to.shutdown().await;
            return Ok(());
        }
        frames.feed(&buffer[..n], requests, &transfer)?;
        if requests {
            let mut state = transfer.lock().unwrap_or_else(|e| e.into_inner());
            state.bytes += n as u64;
        }
        to.write_all(&buffer[..n]).await.context("write")?;
        // TLS keeps what the connection did not take at once until it is
        // flushed; both VMMs would wait for it forever.
        to.flush().await.context("flush")?;
        if requests && max_bandwidth > 0 {
            sent += n as u64;
            let due = Duration::from_secs_f64(sent as f64 / max_bandwidth as f64);
            let elapsed = began.elapsed();
            if due > elapsed {
                tokio::time::sleep(due - elapsed).await;
            }
        }
    }
}

/// Copy both ways until the transfer ends. On the source the requests come
/// from the VMM's unix connection; on the destination from the TCP peer,
/// which TLS may wrap (migration_tls: Cloud Hypervisor has none of its own,
/// the shim ends it).
async fn bridge<S>(tcp: S, unix: UnixStream, transfer: Transfer, source: bool, max_bandwidth: u64)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (tcp_read, tcp_write) = tokio::io::split(tcp);
    let (unix_read, unix_write) = unix.into_split();
    if source {
        // The VMM closes its side once it has its last answer, or has given
        // up. Then it is over, also when the destination's host is gone and
        // its side never ends.
        let requests = pump(unix_read, tcp_write, true, transfer.clone(), max_bandwidth);
        let responses = pump(tcp_read, unix_write, false, transfer, 0);
        tokio::pin!(requests);
        let ended = tokio::select! {
            ended = &mut requests => ended,
            answered = responses => {
                log_end("responses", answered);
                requests.await
            }
        };
        log_end("requests", ended);
    } else {
        let (requests, responses) = tokio::join!(
            pump(tcp_read, unix_write, true, transfer.clone(), 0),
            pump(unix_read, tcp_write, false, transfer, 0)
        );
        log_end("requests", requests);
        log_end("responses", responses);
    }
}

fn log_end(what: &str, ended: Result<()>) {
    if let Err(error) = ended {
        info!(sl!(), "the migration's {} ended: {:?}", what, error);
    }
}

/// Wait until the VMM has given its VM back after a failed transfer, and says
/// how it stands. `running`: it ran before, and the destination does not have
/// it, so it is to run again.
async fn settle(api_socket_path: &str, running: bool) -> Result<State> {
    let deadline = tokio::time::Instant::now() + VMM_SETTLE_TIMEOUT;
    // During a migration vm.info tells how the VM stood before it. That it is
    // over shows in that there is none to cancel any more; until then a cancel
    // does no harm, as the connection is gone.
    while cloud_hypervisor_vm_cancel_migration_on(api_socket_path)
        .await
        .is_ok()
    {
        if tokio::time::Instant::now() > deadline {
            return Err(anyhow!("the VMM does not end the migration"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let state = cloud_hypervisor_vm_info_on(api_socket_path)
        .await
        .context("the VMM is gone")?
        .state;
    if running && matches!(state, State::Paused) {
        // It saw `Complete` go out and cannot know that it was held back.
        cloud_hypervisor_vm_resume_on(api_socket_path)
            .await
            .context("resume the VM")?;
        return Ok(State::Running);
    }
    Ok(state)
}

/// The end of a transfer that the VMM began, after its bridge ended.
async fn conclude(api_socket_path: &str, transfer: &Transfer, running: bool) {
    let (acknowledged, undecided) = {
        let state = transfer.lock().unwrap_or_else(|e| e.into_inner());
        (state.complete_acknowledged, state.complete_unanswered)
    };
    if acknowledged {
        // The VMM ends itself; its own clean-up cannot bring the VM back.
        set_status(transfer, "completed", String::new());
        return;
    }
    let settled = settle(api_socket_path, running && !undecided).await;
    let mut state = transfer.lock().unwrap_or_else(|e| e.into_inner());
    if state.status != "active" {
        return;
    }
    state.undecided = undecided;
    let mut errors = vec![];
    if !state.error.is_empty() {
        errors.push(std::mem::take(&mut state.error));
    }
    if undecided {
        errors.push(
            "the destination was told to run the VM and its answer was lost: it may hold the VM"
                .to_string(),
        );
    }
    match settled {
        Ok(State::Running) if !undecided => {}
        Ok(State::Paused) if undecided || !running => {}
        Ok(other) => errors.push(format!("the VM is {other:?} here")),
        Err(error) => errors.push(format!("the VM did not come back here: {error:#}")),
    }
    if errors.is_empty() {
        errors.push("the connection ended before the destination took the VM".to_string());
    }
    state.error = errors.join("; ");
    state.status = if state.cancel_requested && !undecided {
        "cancelled"
    } else {
        "failed"
    }
    .to_string();
}

/// Send the VM to `uri`: the shim connects, the VMM sends through a unix
/// socket of the sandbox. Returns what aborts the bridge, for a cancel, and
/// the task that follows the transfer to its end.
pub(crate) async fn send(
    id: &str,
    api_socket_path: String,
    uri: &str,
    transfer: Transfer,
    params: &MigrationParams,
    user: Option<&VmmUser>,
) -> Result<(AbortHandle, JoinHandle<()>)> {
    let MigrationParams {
        downtime_ms,
        max_bandwidth,
        tls,
        ..
    } = *params;
    let address = tcp_address(uri)?;
    let std_tcp = std::net::TcpStream::connect_timeout(&address, CONNECT_TIMEOUT)
        .with_context(|| format!("migration_failed: connect to {address}"))?;
    std_tcp
        .set_nonblocking(true)
        .context("migration_failed: the connection")?;
    let tcp = TcpStream::from_std(std_tcp).context("migration_failed: the connection")?;
    // With TLS the handshake is the send's, before the VMM is asked to
    // send: a destination whose certificate does not verify gets nothing.
    let tcp: Box<dyn Stream> = if tls {
        let config = crate::migration_tls::client_config(std::path::Path::new(
            crate::migration_tls::TLS_DIR,
        ))?;
        let secure = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio_rustls::TlsConnector::from(config)
                .connect(crate::migration_tls::server_name(address.ip()), tcp),
        )
        .await
        .map_err(|_| anyhow!("migration_failed: the TLS of {address} timed out"))?
        .with_context(|| format!("migration_failed: the TLS of {address}"))?;
        Box::new(secure)
    } else {
        Box::new(tcp)
    };
    // How the VM is to be found again if it does not leave.
    let running = matches!(
        cloud_hypervisor_vm_info_on(&api_socket_path)
            .await
            .context("migration_failed: the state of the VM")?
            .state,
        State::Running
    );
    let path = socket_path(id, OUT_SOCKET);
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)
        .with_context(|| format!("migration_failed: listen on {}", path.display()))?;
    if let Some(user) = user {
        user.give_socket(&path)?;
    }
    let bridge_transfer = transfer.clone();
    let bridge_task = tokio::spawn(async move {
        let accepted = tokio::time::timeout(VMM_CONNECT_TIMEOUT, listener.accept()).await;
        let error = match accepted {
            Ok(Ok((unix, _))) => {
                return bridge(tcp, unix, bridge_transfer, true, max_bandwidth).await;
            }
            Ok(Err(error)) => error.to_string(),
            Err(_) => "timed out".to_string(),
        };
        let mut state = bridge_transfer.lock().unwrap_or_else(|e| e.into_inner());
        state.error = format!("the VMM did not connect for the transfer: {error}");
    });
    let abort = bridge_task.abort_handle();
    let destination_url = format!("unix:{}", path.display());
    let end_task = tokio::spawn(async move {
        // This answers as soon as the VMM has begun.
        let begun = cloud_hypervisor_vm_send_migration_on(
            &api_socket_path,
            VmSendMigrationData {
                destination_url,
                downtime_ms: NonZeroU64::new(downtime_ms).unwrap_or(DEFAULT_DOWNTIME_MS),
                timeout_s: TRANSFER_TIMEOUT_S,
                timeout_strategy: "Cancel".to_string(),
            },
        )
        .await;
        match begun {
            Ok(_) => {
                let _ = bridge_task.await;
                conclude(&api_socket_path, &transfer, running).await;
            }
            Err(error) => {
                bridge_task.abort();
                set_status(&transfer, "failed", format!("{error:#}"));
            }
        }
        let _ = std::fs::remove_file(&path);
    });
    Ok((abort, end_task))
}

/// Receive the VM: the VMM listens on a unix socket of the sandbox, the
/// shim accepts the TCP side and bridges. The TCP listener is bound now, so
/// that a port in use fails the create.
pub(crate) async fn receive(
    id: &str,
    api_socket_path: String,
    uri: &str,
    transfer: Transfer,
    tls: bool,
) -> Result<(JoinHandle<()>, JoinHandle<()>)> {
    let address = tcp_address(uri)?;
    // The certificates are read now: a destination without them fails its
    // create, before the source sends anything.
    let tls = if tls {
        Some(crate::migration_tls::server_config(std::path::Path::new(
            crate::migration_tls::TLS_DIR,
        ))?)
    } else {
        None
    };
    let std_listener = std::net::TcpListener::bind(address)
        .with_context(|| format!("migration_failed: listen on {address}"))?;
    std_listener
        .set_nonblocking(true)
        .context("migration_failed: the listener")?;
    let listener = tokio::net::TcpListener::from_std(std_listener)
        .context("migration_failed: the listener")?;
    let path = socket_path(id, IN_SOCKET);
    let _ = std::fs::remove_file(&path);
    let api_path = api_socket_path.clone();
    let api_transfer = transfer.clone();
    let receiver_url = format!("unix:{}", path.display());
    let api_task = tokio::spawn(async move {
        let result = cloud_hypervisor_vm_receive_migration_on(
            &api_path,
            VmReceiveMigrationData { receiver_url },
        )
        .await;
        match result {
            Ok(_) => {
                // An abandoned transfer answers Ok too: the VM says.
                match cloud_hypervisor_vm_info_on(&api_path).await {
                    Ok(info) if matches!(info.state, State::Running | State::Paused) => {
                        set_status(&api_transfer, "completed", String::new());
                    }
                    Ok(info) => set_status(
                        &api_transfer,
                        "failed",
                        format!("the transfer was abandoned; the VM is {:?}", info.state),
                    ),
                    Err(error) => set_status(
                        &api_transfer,
                        "failed",
                        format!("the transfer was abandoned: {error:#}"),
                    ),
                }
            }
            Err(error) => set_status(&api_transfer, "failed", format!("{error:#}")),
        }
    });
    let bridge_transfer = transfer.clone();
    let accept_task = tokio::spawn(async move {
        let accepted = tokio::time::timeout(ACCEPT_TIMEOUT, listener.accept()).await;
        let tcp: Box<dyn Stream> = match accepted {
            Ok(Ok((stream, peer))) => {
                info!(sl!(), "the migration connected from {}", peer);
                match tls {
                    Some(config) => {
                        let accepted = tokio::time::timeout(
                            CONNECT_TIMEOUT,
                            tokio_rustls::TlsAcceptor::from(config).accept(stream),
                        )
                        .await;
                        match accepted {
                            Ok(Ok(secure)) => Box::new(secure),
                            Ok(Err(error)) => {
                                set_status(
                                    &bridge_transfer,
                                    "failed",
                                    format!("the migration's TLS from {peer}: {error}"),
                                );
                                return;
                            }
                            Err(_) => {
                                set_status(
                                    &bridge_transfer,
                                    "failed",
                                    format!("the migration's TLS from {peer} timed out"),
                                );
                                return;
                            }
                        }
                    }
                    None => Box::new(stream),
                }
            }
            Ok(Err(error)) => {
                set_status(
                    &bridge_transfer,
                    "failed",
                    format!("the migration's connection was not accepted: {error}"),
                );
                return;
            }
            Err(_) => {
                warn!(sl!(), "no migration connected within {:?}", ACCEPT_TIMEOUT);
                return;
            }
        };
        // The VMM binds the socket inside its API call.
        let deadline = tokio::time::Instant::now() + VMM_LISTEN_TIMEOUT;
        let unix = loop {
            match connect_to_vmm(&path).await {
                Ok(unix) => break unix,
                Err(error) if tokio::time::Instant::now() < deadline => {
                    debug!(sl!(), "the VMM does not listen yet: {}", error);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => {
                    set_status(
                        &bridge_transfer,
                        "failed",
                        format!("the VMM does not listen for the transfer: {error}"),
                    );
                    return;
                }
            }
        };
        bridge(tcp, unix, bridge_transfer, false, 0).await;
    });
    Ok((accept_task, api_task))
}

async fn connect_to_vmm(path: &std::path::Path) -> std::io::Result<UnixStream> {
    let socket = VmmSocket::open(path)?;
    UnixStream::connect(socket.path()).await
}

/// A migration's connection, TLS or not.
trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

pub(crate) fn unsupported(what: &str) -> anyhow::Error {
    anyhow!("migration_unsupported: Cloud Hypervisor {what}")
}

impl CloudHypervisorInner {
    pub(crate) fn set_incoming(&mut self, incoming: Option<MigrateIn>) {
        self.incoming = incoming;
    }

    pub(crate) fn transfer_active(&self) -> bool {
        self.transfer
            .as_ref()
            .map(|transfer| progress(transfer).status == "active")
            .unwrap_or(false)
    }

    /// The VM was sent away: the VMM ended itself with it.
    pub(crate) fn vm_left(&self) -> bool {
        self.incoming.is_none()
            && self
                .transfer
                .as_ref()
                .map(|transfer| progress(transfer).status == "completed")
                .unwrap_or(false)
    }

    pub(crate) async fn migration_send(
        &mut self,
        uri: &str,
        params: &MigrationParams,
    ) -> Result<()> {
        if self.state != VmmState::VmRunning {
            return Err(anyhow!("migration_invalid: the VM does not run"));
        }
        if self.transfer_active() {
            return Err(anyhow!("migration_invalid: a migration is under way"));
        }
        if !params.copy.is_empty() {
            return Err(anyhow!(
                "migration_unsupported: Cloud Hypervisor copies no block device; only a Cinder root migrates under it"
            ));
        }
        let transfer = new_transfer();
        let (bridge, end) = send(
            &self.id,
            get_api_socket_path(&self.id)?,
            uri,
            transfer.clone(),
            params,
            self.vmm_user.as_ref(),
        )
        .await?;
        self.bridge = Some(bridge);
        self.migration_tasks.push(end);
        self.transfer = Some(transfer);
        Ok(())
    }

    pub(crate) fn migration_progress(&self) -> Result<MigrationProgress> {
        Ok(match &self.transfer {
            Some(transfer) => progress(transfer),
            None => MigrationProgress {
                status: "none".to_string(),
                ..Default::default()
            },
        })
    }

    /// Drop the bridge: the VMM reads a failed transfer and resumes its VM.
    /// Not once the destination was told to run it.
    pub(crate) fn migration_cancel(&mut self) -> Result<()> {
        let transfer = self
            .transfer
            .as_ref()
            .context("migration_invalid: no migration is under way")?;
        {
            let mut state = transfer.lock().unwrap_or_else(|e| e.into_inner());
            if state.status != "active" {
                return Err(anyhow!("migration_invalid: the transfer ended"));
            }
            if state.complete_acknowledged || state.complete_unanswered {
                return Err(anyhow!(
                    "migration_invalid: the destination was told to run the VM already"
                ));
            }
            state.cancel_requested = true;
        }
        if let Some(bridge) = self.bridge.take() {
            bridge.abort();
        }
        Ok(())
    }

    pub(crate) async fn migration_receive(&mut self) -> Result<()> {
        let incoming = self
            .incoming
            .clone()
            .context("migration_invalid: this VM does not receive a migration")?;
        if self.state != VmmState::VmmServerReady {
            return Err(anyhow!("migration_invalid: the VMM is not started"));
        }
        if !incoming.copied_indexes().is_empty() {
            return Err(anyhow!(
                "migration_unsupported: Cloud Hypervisor exports no block device for a copy"
            ));
        }
        if self.transfer.is_some() {
            return Ok(());
        }
        let transfer = new_transfer();
        let (accept, api) = receive(
            &self.id,
            get_api_socket_path(&self.id)?,
            &incoming.uri,
            transfer.clone(),
            incoming.tls,
        )
        .await?;
        self.migration_tasks.push(accept);
        self.migration_tasks.push(api);
        self.transfer = Some(transfer);
        Ok(())
    }

    /// The VMM opens the disks of the VM it receives by their paths, in its
    /// own tree (ADR-064).
    pub(crate) fn migration_admit_disks(&mut self, disks: Vec<(String, bool)>) -> Result<()> {
        if self.incoming.is_none() {
            return Err(anyhow!(
                "migration_invalid: this VM does not receive a migration"
            ));
        }
        self.awaited_disks = disks.iter().map(|(path, _)| path.clone()).collect();
        let Some(tree) = &self.vmm_tree else {
            return Ok(());
        };
        for (path, readonly) in disks {
            info!(
                sl!(),
                "the VM that arrives may open {} (read-only: {})", path, readonly
            );
            tree.add_disk(&path, readonly)?;
        }
        Ok(())
    }

    /// The VMM carries its own configuration to the destination, taps by
    /// name included: no pins.
    pub(crate) fn migration_networks(&self) -> Result<Vec<NetworkPin>> {
        Ok(vec![])
    }
}

/// Nova Kata (ADR-052): a disk the VM received does not have is one to add,
/// unless the VM should have arrived with it. Adding that one would give the
/// guest a disk its source did not have, for a request that is to find one:
/// it is refused, and nothing is plugged.
pub(super) fn refuse_missing_disk(
    awaited: &std::collections::HashSet<String>,
    path: &str,
) -> Result<()> {
    if awaited.contains(path) {
        return Err(anyhow!(
            "volume_update_conflict: the VM arrived without its disk {}",
            path
        ));
    }
    Ok(())
}

/// Nova Kata (ADR-052): the VMM's name and PCI address of the one disk the
/// VM has at `path`; None when it has none there.
pub(super) fn received_disk(
    info: &ch_config::VmInfo,
    path: &str,
    readonly: bool,
    bound: &std::collections::HashMap<String, String>,
) -> Result<Option<(String, String)>> {
    let disks: Vec<_> = info
        .config
        .disks
        .iter()
        .flatten()
        .filter(|disk| disk.path.as_deref() == Some(std::path::Path::new(path)))
        .collect();
    let disk = match disks.as_slice() {
        [] => return Ok(None),
        [disk] => disk,
        _ => {
            return Err(anyhow!(
                "volume_update_conflict: the VM received has {} disks at {}",
                disks.len(),
                path
            ))
        }
    };
    if disk.readonly != readonly {
        return Err(anyhow!(
            "volume_update_conflict: the VM received has {} in another mode",
            path
        ));
    }
    let id = disk
        .id
        .clone()
        .ok_or_else(|| anyhow!("volume_update_conflict: the VMM has no name for {}", path))?;
    // One disk is one device: removing either of two bound to it would
    // unplug the other's.
    if bound.values().any(|name| name == &id) {
        return Err(anyhow!(
            "volume_update_conflict: the disk {} at {} is another device's",
            id,
            path
        ));
    }
    // The address is that of the disk's PCI device, the node the disk's
    // own is a part of.
    let bdf = info
        .device_tree
        .as_ref()
        .and_then(|tree| {
            let node = tree.get(&id)?;
            match &node.pci_bdf {
                Some(bdf) => Some(bdf.clone()),
                None => tree.get(node.parent.as_ref()?)?.pci_bdf.clone(),
            }
        })
        .ok_or_else(|| {
            anyhow!(
                "volume_update_conflict: the VMM has no PCI address for {}",
                id
            )
        })?;
    Ok(Some((id, bdf)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // What the VMM answers of a VM it received: its disks in the
    // configuration, their PCI addresses in the device tree.
    fn received(disks: &[(&str, &str, bool)], pci: &[(&str, Option<&str>)]) -> ch_config::VmInfo {
        let mut info = ch_config::VmInfo::default();
        info.config.disks = Some(
            disks
                .iter()
                .map(|(path, id, readonly)| ch_config::DiskConfig {
                    path: Some(path.into()),
                    id: Some((*id).into()),
                    readonly: *readonly,
                    ..Default::default()
                })
                .collect(),
        );
        info.device_tree = Some(
            pci.iter()
                .map(|(id, _)| {
                    (
                        (*id).to_string(),
                        ch_config::DeviceNode {
                            id: (*id).into(),
                            parent: Some(format!("_virtio-pci-{id}")),
                            pci_bdf: None,
                        },
                    )
                })
                .chain(pci.iter().map(|(id, bdf)| {
                    (
                        format!("_virtio-pci-{id}"),
                        ch_config::DeviceNode {
                            id: format!("_virtio-pci-{id}"),
                            parent: None,
                            pci_bdf: bdf.map(Into::into),
                        },
                    )
                }))
                .collect(),
        );
        info
    }

    #[test]
    fn a_disk_the_vm_arrived_with_is_found_by_its_path() {
        let none = std::collections::HashMap::new();
        let info = received(
            &[("/dev/a", "_disk3", false), ("/dev/b", "_disk4", true)],
            &[
                ("_disk3", Some("0000:00:07.0")),
                ("_disk4", Some("0000:00:08.0")),
            ],
        );
        assert_eq!(
            received_disk(&info, "/dev/a", false, &none).unwrap(),
            Some(("_disk3".into(), "0000:00:07.0".into()))
        );
        assert_eq!(
            received_disk(&info, "/dev/b", true, &none).unwrap(),
            Some(("_disk4".into(), "0000:00:08.0".into()))
        );
        // A disk the VM has not is one to add.
        assert_eq!(received_disk(&info, "/dev/c", false, &none).unwrap(), None);
    }

    #[test]
    fn a_disk_the_vm_should_have_arrived_with_is_not_added() {
        let awaited = std::collections::HashSet::from(["/dev/a".to_string()]);
        let error = refuse_missing_disk(&awaited, "/dev/a").unwrap_err();
        assert!(error.to_string().starts_with("volume_update_conflict: "));
        // A volume attached after the migration; and one that was bound,
        // detached and is attached again.
        refuse_missing_disk(&awaited, "/dev/b").unwrap();
        refuse_missing_disk(&Default::default(), "/dev/a").unwrap();
    }

    #[test]
    fn the_disks_a_source_announced_are_awaited() {
        let disks = || vec![("/dev/a".to_string(), false), ("/dev/b".to_string(), true)];
        let mut ch = CloudHypervisorInner::default();
        assert!(ch.migration_admit_disks(disks()).is_err());
        assert!(ch.awaited_disks.is_empty());

        ch.set_incoming(Some(MigrateIn {
            version: 1,
            source_generation: String::new(),
            uri: "tcp:127.0.0.1:1".to_string(),
            blocks: vec![],
            networks: vec![],
            paused: false,
            tls: false,
        }));
        ch.migration_admit_disks(disks()).unwrap();
        assert!(refuse_missing_disk(&ch.awaited_disks, "/dev/a").is_err());
        assert!(refuse_missing_disk(&ch.awaited_disks, "/dev/b").is_err());
        refuse_missing_disk(&ch.awaited_disks, "/dev/c").unwrap();
    }

    #[test]
    fn a_disk_the_vm_arrived_with_is_not_guessed() {
        let none = std::collections::HashMap::new();
        // Another mode than the volume's.
        let info = received(
            &[("/dev/a", "_disk3", true)],
            &[("_disk3", Some("0000:00:07.0"))],
        );
        assert!(received_disk(&info, "/dev/a", false, &none).is_err());
        // Two disks of one path.
        let info = received(
            &[("/dev/a", "_disk3", false), ("/dev/a", "_disk4", false)],
            &[
                ("_disk3", Some("0000:00:07.0")),
                ("_disk4", Some("0000:00:08.0")),
            ],
        );
        assert!(received_disk(&info, "/dev/a", false, &none).is_err());
        // A disk that is another device's already.
        let info = received(
            &[("/dev/a", "_disk3", false)],
            &[("_disk3", Some("0000:00:07.0"))],
        );
        let taken = std::collections::HashMap::from([("other".to_string(), "_disk3".to_string())]);
        assert!(received_disk(&info, "/dev/a", false, &taken).is_err());
        let free = std::collections::HashMap::from([("other".to_string(), "_disk4".to_string())]);
        assert!(received_disk(&info, "/dev/a", false, &free)
            .unwrap()
            .is_some());
        // No PCI address: the guest's agent could not be told where it is.
        let info = received(&[("/dev/a", "_disk3", false)], &[("_disk3", None)]);
        assert!(received_disk(&info, "/dev/a", false, &none).is_err());
        let mut info = received(&[("/dev/a", "_disk3", false)], &[]);
        assert!(received_disk(&info, "/dev/a", false, &none).is_err());
        info.device_tree = None;
        assert!(received_disk(&info, "/dev/a", false, &none).is_err());
    }

    #[test]
    fn the_device_tree_of_the_vmm_reads() {
        // As Cloud Hypervisor v55.0 writes it in the information of a VM;
        // null of a VM that is not created.
        type Tree = Option<std::collections::HashMap<String, ch_config::DeviceNode>>;
        let tree: Tree = serde_json::from_value(serde_json::json!({
            "_disk3": {"id": "_disk3", "resources": [], "parent": "_virtio-pci-_disk3",
                       "children": []},
            "_virtio-pci-_disk3": {"id": "_virtio-pci-_disk3", "resources": [],
                                   "children": ["_disk3"], "pci_bdf": "0000:00:06.0"},
        }))
        .unwrap();
        let tree = tree.unwrap();
        assert_eq!(tree["_disk3"].pci_bdf, None);
        assert_eq!(tree["_disk3"].parent.as_deref(), Some("_virtio-pci-_disk3"));
        let pci = &tree["_virtio-pci-_disk3"];
        assert_eq!(pci.pci_bdf.as_deref(), Some("0000:00:06.0"));
        assert_eq!(pci.parent, None);
        let tree: Tree = serde_json::from_value(serde_json::Value::Null).unwrap();
        assert!(tree.is_none());
    }

    fn frame(word: u16, length: u64) -> Vec<u8> {
        let mut bytes = vec![0u8; HEADER];
        bytes[..2].copy_from_slice(&word.to_le_bytes());
        bytes[8..].copy_from_slice(&length.to_le_bytes());
        bytes
    }

    #[test]
    fn the_acknowledged_complete_is_seen_across_split_reads() {
        let transfer = new_transfer();
        let mut requests = Frames::default();
        let mut responses = Frames::default();
        // Config with a payload, answered Ok; Complete, answered Ok.
        let mut config = frame(2, 5);
        config.extend_from_slice(b"hello");
        requests.feed(&config[..7], true, &transfer).unwrap();
        requests.feed(&config[7..], true, &transfer).unwrap();
        responses
            .feed(&frame(STATUS_OK, 0), false, &transfer)
            .unwrap();
        assert!(!transfer.lock().unwrap().complete_acknowledged);
        requests
            .feed(&frame(COMMAND_COMPLETE, 0), true, &transfer)
            .unwrap();
        let ok = frame(STATUS_OK, 0);
        responses.feed(&ok[..3], false, &transfer).unwrap();
        assert!(!transfer.lock().unwrap().complete_acknowledged);
        responses.feed(&ok[3..], false, &transfer).unwrap();
        assert!(transfer.lock().unwrap().complete_acknowledged);
    }

    #[test]
    fn the_contents_of_memory_are_no_frames() {
        // Two ranges, whose contents look like the answer to everything.
        let mut sent = frame(COMMAND_MEMORY, 32);
        for (address, length) in [(0x1000u64, 48u64), (0x8000, 21)] {
            sent.extend_from_slice(&address.to_le_bytes());
            sent.extend_from_slice(&length.to_le_bytes());
        }
        sent.extend_from_slice(&frame(COMMAND_COMPLETE, u64::MAX).repeat(3));
        sent.extend_from_slice(&[0xff; 21]);
        sent.extend_from_slice(&frame(3, 2));
        sent.extend_from_slice(b"{}");
        let complete = frame(COMMAND_COMPLETE, 0);
        // However the reads split it.
        for step in [1, 7, 16, 40, 1000] {
            let transfer = new_transfer();
            let mut requests = Frames::default();
            for part in sent.chunks(step) {
                requests.feed(part, true, &transfer).unwrap();
            }
            assert!(!transfer.lock().unwrap().complete_unanswered);
            assert_eq!(transfer.lock().unwrap().last_command, 3);
            requests.feed(&complete, true, &transfer).unwrap();
            assert!(transfer.lock().unwrap().complete_unanswered);
        }
    }

    #[test]
    fn an_error_to_complete_is_not_an_acknowledgement() {
        let transfer = new_transfer();
        let mut requests = Frames::default();
        let mut responses = Frames::default();
        requests
            .feed(&frame(COMMAND_COMPLETE, 0), true, &transfer)
            .unwrap();
        assert!(transfer.lock().unwrap().complete_unanswered);
        responses.feed(&frame(2, 0), false, &transfer).unwrap();
        assert!(!transfer.lock().unwrap().complete_acknowledged);
        assert!(!transfer.lock().unwrap().complete_unanswered);
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Destination {
        TakesTheVm,
        /// It ends the connection in place of the answer to the first request.
        Dies,
        Refuses,
        /// It ends the connection in place of the answer to `Complete`.
        LosesTheAnswer,
        /// It waits with the answer to the first request until a cancel came.
        IsCancelled,
    }

    struct Told {
        progress: MigrationProgress,
        /// What was asked of the VMM, apart from how it stands.
        calls: Vec<String>,
        /// Whether `Complete` reached the destination.
        completed: bool,
    }

    /// A transfer between a VMM that does as Cloud Hypervisor 55 does, and a
    /// destination that ends it as it is told to.
    async fn transfer(end: Destination) -> Told {
        use std::io::{Read, Write};
        use std::os::unix::net::{UnixListener, UnixStream};

        fn read_frame(from: &mut impl Read) -> std::io::Result<u16> {
            let mut header = [0u8; HEADER];
            from.read_exact(&mut header)?;
            Ok(u16::from_le_bytes([header[0], header[1]]))
        }

        struct Vmm {
            state: &'static str,
            migrating: bool,
            calls: Vec<String>,
        }
        let vmm = Arc::new(Mutex::new(Vmm {
            state: "Running",
            migrating: false,
            calls: vec![],
        }));
        let id = format!("kata-test-{}-{}", std::process::id(), end as u8);
        let directory = get_vmm_socket_dir(&id);
        std::fs::create_dir_all(&directory).unwrap();
        let api_path = format!("{directory}/api.sock");
        let mut config = ch_config::VmConfig::default();
        config.cpus.max_phys_bits = 46;
        let config = serde_json::to_string(&config).unwrap();
        let api = UnixListener::bind(&api_path).unwrap();

        let served = vmm.clone();
        std::thread::spawn(move || {
            for stream in api.incoming() {
                let mut stream = stream.unwrap();
                // The whole request: the body is written on its own.
                let mut request = String::new();
                while !request.contains("\r\n\r\n")
                    || (request.contains("Content-Length") && !request.ends_with('}'))
                {
                    let mut part = [0u8; 4096];
                    let n = stream.read(&mut part).unwrap();
                    request.push_str(std::str::from_utf8(&part[..n]).unwrap());
                }
                let call = request
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .rsplit('/')
                    .next()
                    .unwrap()
                    .to_string();
                let mut state = served.lock().unwrap();
                if call != "vm.info" {
                    state.calls.push(call.clone());
                }
                let answer = match call.as_str() {
                    "vm.info" => {
                        // While it migrates it tells how the VM stood before.
                        let now = if state.migrating {
                            "Running"
                        } else {
                            state.state
                        };
                        let body = format!(r#"{{"config":{config},"state":"{now}"}}"#);
                        format!(
                            "HTTP/1.1 200 \r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "vm.cancel-migration" if !state.migrating => {
                        "HTTP/1.1 409 \r\nContent-Length: 4\r\n\r\nnone".to_string()
                    }
                    _ => "HTTP/1.1 204 \r\n\r\n".to_string(),
                };
                if call == "vm.resume" {
                    state.state = "Running";
                }
                if call == "vm.send-migration" {
                    state.migrating = true;
                    let url = request.split("unix:").nth(1).unwrap();
                    let path = url.split('"').next().unwrap().to_string();
                    let vmm = served.clone();
                    std::thread::spawn(move || {
                        let mut socket = UnixStream::connect(path).unwrap();
                        let mut ask = |command| -> std::io::Result<u16> {
                            socket.write_all(&frame(command, 0))?;
                            read_frame(&mut socket)
                        };
                        let first = ask(1);
                        let last = first.is_ok().then(|| ask(COMMAND_COMPLETE));
                        drop(socket);
                        // It takes its time to give the VM back.
                        std::thread::sleep(Duration::from_millis(200));
                        let mut state = vmm.lock().unwrap();
                        state.state = match last {
                            Some(Err(_)) => "Paused",
                            _ => "Running",
                        };
                        state.migrating = false;
                    });
                }
                drop(state);
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let uri = format!("tcp:{}", listener.local_addr().unwrap());
        let (cancelled, wait_for_cancel) = std::sync::mpsc::channel::<()>();
        let destination = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            assert_eq!(read_frame(&mut socket).unwrap(), 1);
            match end {
                Destination::Dies => return false,
                Destination::IsCancelled => wait_for_cancel.recv().unwrap(),
                _ => {}
            }
            socket.write_all(&frame(STATUS_OK, 0)).unwrap();
            if !matches!(read_frame(&mut socket), Ok(COMMAND_COMPLETE)) {
                return false;
            }
            match end {
                Destination::Refuses => socket.write_all(&frame(2, 0)).unwrap(),
                Destination::LosesTheAnswer => {}
                _ => socket.write_all(&frame(STATUS_OK, 0)).unwrap(),
            }
            true
        });

        let transfer = new_transfer();
        let params = MigrationParams::default();
        let (_abort, task) = send(&id, api_path, &uri, transfer.clone(), &params, None)
            .await
            .unwrap();
        if end == Destination::IsCancelled {
            while !vmm.lock().unwrap().migrating {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // As late as a cancel can be: the bridge still stands.
            transfer.lock().unwrap().cancel_requested = true;
            cancelled.send(()).unwrap();
        }
        assert_eq!(progress(&transfer).status, "active");
        task.await.unwrap();
        let completed = destination.join().unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
        let calls = vmm.lock().unwrap().calls.clone();
        Told {
            progress: progress(&transfer),
            calls,
            completed,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_end_is_that_of_the_transfer_not_of_the_call() {
        let told = transfer(Destination::TakesTheVm).await;
        assert_eq!(told.progress.status, "completed");
        assert_eq!(told.progress.error, "");
        assert_eq!(told.calls, ["vm.send-migration"]);

        for end in [Destination::Dies, Destination::Refuses] {
            let told = transfer(end).await;
            assert_eq!(told.progress.status, "failed");
            assert!(!told.progress.undecided);
            // It was waited for until the VMM had the VM back.
            let cancels = told.calls.iter().filter(|c| *c == "vm.cancel-migration");
            assert!(cancels.count() > 1, "{:?}", told.calls);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lost_answer_to_complete_is_undecided() {
        let told = transfer(Destination::LosesTheAnswer).await;
        assert!(told.completed);
        assert_eq!(told.progress.status, "failed");
        assert!(told.progress.undecided);
        assert!(told.progress.error.contains("may hold the VM"));
        assert!(!told.calls.contains(&"vm.resume".to_string()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancel_holds_complete_back() {
        let told = transfer(Destination::IsCancelled).await;
        assert!(!told.completed);
        assert_eq!(told.progress.status, "cancelled");
        assert!(!told.progress.undecided);
        // The VMM cannot know that it did not arrive.
        assert_eq!(told.calls.last().unwrap(), "vm.resume");
    }

    #[test]
    fn progress_reads_the_state() {
        let transfer = new_transfer();
        assert_eq!(progress(&transfer).status, "active");
        set_status(&transfer, "failed", "x".into());
        set_status(&transfer, "completed", String::new());
        let read = progress(&transfer);
        assert_eq!((read.status.as_str(), read.error.as_str()), ("failed", "x"));
    }
}
