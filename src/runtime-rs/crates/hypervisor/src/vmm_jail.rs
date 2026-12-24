// Copyright 2026 OpenStack Nova Kata contributors
//
// SPDX-License-Identifier: Apache-2.0

//! Nova Kata (ADR-064): what a VMM is on the host.
//!
//! A VMM process runs a tenant's devices, so a guest that breaks out of its
//! VM is that process. It gets nothing a VM does not need: a user of its own,
//! which no other process on the host has, no capability, no way to gain one,
//! and a root directory that holds its own program, its kernel, its image and
//! the few device nodes it opens itself. Disks, taps, vhost devices and
//! sockets are opened by the shim and handed over as descriptors.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use anyhow::{anyhow, bail, Context, Result};
use kata_sys_util::fs::open_path;

use crate::utils::clear_cloexec;

/// A C string of this file.
macro_rules! c_str {
    ($text:literal) => {
        concat!($text, "\0").as_ptr().cast::<libc::c_char>()
    };
}

/// The users of the VMMs. The range is numeric only, no account is made: it
/// is above what systemd gives to containers (to 1879048191) and what sssd
/// maps by default (to 2000200000), and below 2^31.
const USER_BASE: u32 = 2_100_000_000;
const USER_COUNT: u32 = 65_536;
const USER_DIR: &str = "/run/kata-vmm-users";
/// One node for every block device that is or was a disk of a VMM.
const DISK_DIR: &str = "/run/kata-vmm-disks";

/// Of linux/mount.h; libc does not have it for musl.
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x4;

/// A host user no other VMM of this host has. Its lock file is locked by the
/// shim and, through the inherited descriptor, by the VMM: the user is free
/// again only when both have ended, however they ended.
#[derive(Debug)]
pub struct VmmUser {
    id: u32,
    lock: File,
}

impl VmmUser {
    pub fn allocate(name: &str) -> Result<Self> {
        Self::allocate_in(Path::new(USER_DIR), name, USER_COUNT)
    }

    fn allocate_in(dir: &Path, name: &str, count: u32) -> Result<Self> {
        match DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).with_context(|| format!("vmm_jail: create {dir:?}")),
        }
        let start = user_hint(name) % count;
        for step in 0..count {
            let id = USER_BASE + (start + step) % count;
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(dir.join(id.to_string()))
                .with_context(|| format!("vmm_jail: open the lock of user {id}"))?;
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Self { id, lock });
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::WouldBlock {
                return Err(error).with_context(|| format!("vmm_jail: lock user {id}"));
            }
        }
        bail!("vmm_jail: every user of {dir:?} is taken")
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    /// The VMM inherits the lock.
    pub fn inherit(&self) -> Result<()> {
        clear_cloexec(self.lock.as_raw_fd()).context("vmm_jail: pass the user's lock")
    }

    /// A socket the shim made for the VMM to connect to.
    pub fn give_socket(&self, path: &Path) -> Result<()> {
        give_away(path, self.id)
    }

    /// Called once the VMM is started: no other child of the shim gets it.
    pub fn inherited(&self) -> Result<()> {
        let fd = self.lock.as_raw_fd();
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error()).context("vmm_jail: keep the user's lock");
        }
        Ok(())
    }
}

/// FNV-1a: a server mostly keeps its user from start to start, which makes a
/// host easier to read. Nothing depends on it.
fn user_hint(name: &str) -> u32 {
    name.bytes().fold(0x811c_9dc5, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    })
}

#[derive(Debug)]
struct Bind {
    source: CString,
    target: CString,
    directory: bool,
    /// The mount's flags, besides nosuid and nodev.
    flags: libc::c_ulong,
}

#[derive(Debug)]
struct Node {
    path: CString,
    device: libc::dev_t,
    owned: bool,
}

/// The directory tree and the limits of one VMM. Everything that can fail
/// for a reason of the host is looked at before the fork; `enter` is only
/// system calls on what was prepared.
#[derive(Debug)]
pub struct VmmJail {
    user: u32,
    root: CString,
    directories: Vec<CString>,
    binds: Vec<Bind>,
    nodes: Vec<Node>,
    shm_options: CString,
    memlock: Option<u64>,
    /// Whether the shim adds and removes nodes while the VMM runs (`VmmTree`).
    /// The VMM's user may write no directory of the tree either way.
    open: bool,
    /// What failed between fork and exec: an exec's error is a number only.
    report: (std::io::PipeReader, std::io::PipeWriter),
}

impl VmmJail {
    /// `root` is an empty directory of the sandbox; what is mounted on it is
    /// seen by the VMM only.
    pub fn new(root: &Path, user: &VmmUser, program: &str) -> Result<Self> {
        match DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).with_context(|| format!("vmm_jail: create {root:?}")),
        }
        let mut jail = Self {
            user: user.id(),
            root: path_cstring(root)?,
            directories: Vec::new(),
            binds: Vec::new(),
            nodes: Vec::new(),
            // No size: guest memory is bounded by the sandbox's cgroup.
            shm_options: CString::new(format!("mode=0700,uid={0},gid={0},size=0", user.id()))?,
            memlock: None,
            open: false,
            report: std::io::pipe().context("vmm_jail: the report's pipe")?,
        };
        jail.add_bind(program, libc::MS_RDONLY)?;
        jail.add_directory(Path::new("dev/shm"))?;
        jail.add_device("/dev/null")?;
        jail.add_device("/dev/urandom")?;
        jail.add_owned_device("/dev/kvm")?;
        Ok(jail)
    }

    /// A file or directory of the host the VMM reads at the same path.
    pub fn add_read_only(&mut self, path: &str) -> Result<()> {
        self.add_bind(path, libc::MS_RDONLY | libc::MS_NOEXEC)
    }

    /// A socket of the host's the VMM connects to. It becomes the VMM user's:
    /// to connect is to write.
    pub fn add_socket(&mut self, path: &str) -> Result<()> {
        give_away(path, self.user)?;
        self.add_bind(path, libc::MS_NOEXEC)
    }

    /// A directory, new and empty, in which the VMM makes its own sockets.
    /// What the shim finds there is not to be trusted: `VmmSocket`.
    pub fn add_socket_directory(&mut self, path: &str) -> Result<()> {
        match std::fs::remove_dir_all(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(error).with_context(|| format!("vmm_jail: empty {path}"));
            }
            _ => {}
        }
        DirBuilder::new()
            .mode(0o700)
            .create(path)
            .with_context(|| format!("vmm_jail: create {path}"))?;
        give_away(path, self.user)?;
        self.add_bind(path, libc::MS_NOEXEC)
    }

    /// The shim adds disks to the tree of the running VMM.
    pub fn keep_open(&mut self) {
        self.open = true;
    }

    /// A device node whoever may open on the host.
    pub fn add_device(&mut self, path: &str) -> Result<()> {
        self.add_node(path, false)
    }

    /// A device node that is the VMM user's in its own tree; the host's node
    /// is not changed.
    pub fn add_owned_device(&mut self, path: &str) -> Result<()> {
        self.add_node(path, true)
    }

    /// A PCI device the VMM opens through VFIO by its address: the node of
    /// its IOMMU group, the VFIO container and sysfs, where it looks the
    /// group up.
    pub fn add_vfio(&mut self, address: &str) -> Result<()> {
        if address.is_empty()
            || !address
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b":.".contains(&b))
        {
            bail!("vmm_jail: {address:?} is not a PCI address");
        }
        let link = Path::new("/sys/bus/pci/devices")
            .join(address)
            .join("iommu_group");
        let group = std::fs::read_link(&link)
            .with_context(|| format!("vmm_jail: the IOMMU group of {address}"))?;
        let group = group
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| name.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| anyhow!("vmm_jail: {link:?} names no IOMMU group"))?
            .to_string();
        self.add_read_only("/sys")?;
        self.add_device("/dev/vfio/vfio")?;
        self.add_owned_device(&format!("/dev/vfio/{group}"))
    }

    /// Bytes the VMM may pin, for a VMM that pins guest memory for a device.
    pub fn set_memlock(&mut self, bytes: u64) {
        self.memlock = Some(bytes);
    }

    fn add_directory(&mut self, relative: &Path) -> Result<()> {
        let mut path = PathBuf::new();
        for component in relative.components() {
            let Component::Normal(name) = component else {
                bail!("vmm_jail: {relative:?} is not a plain path");
            };
            path.push(name);
            let directory = path_cstring(&path)?;
            if !self.directories.contains(&directory) {
                self.directories.push(directory);
            }
        }
        Ok(())
    }

    fn add_parents(&mut self, path: &str) -> Result<PathBuf> {
        let relative = Path::new(path)
            .strip_prefix("/")
            .with_context(|| format!("vmm_jail: {path:?} is not absolute"))?
            .to_path_buf();
        let parent = relative
            .parent()
            .ok_or_else(|| anyhow!("vmm_jail: {path:?} has no parent"))?
            .to_path_buf();
        self.add_directory(&parent)?;
        Ok(relative)
    }

    fn add_bind(&mut self, path: &str, flags: libc::c_ulong) -> Result<()> {
        let source = path_cstring(Path::new(path))?;
        // Also what lies in a directory that is there already.
        if self.binds.iter().any(|bind| {
            bind.source == source
                || (bind.directory
                    && Path::new(path)
                        .starts_with(std::ffi::OsStr::from_bytes(bind.source.as_bytes())))
        }) {
            return Ok(());
        }
        let metadata =
            std::fs::metadata(path).with_context(|| format!("vmm_jail: look at {path}"))?;
        if !metadata.is_file() && !metadata.is_dir() && !metadata.file_type().is_socket() {
            bail!("vmm_jail: {path} is neither a file, a directory nor a socket");
        }
        let relative = self.add_parents(path)?;
        self.binds.push(Bind {
            source,
            target: path_cstring(&relative)?,
            directory: metadata.is_dir(),
            flags,
        });
        Ok(())
    }

    fn add_node(&mut self, path: &str, owned: bool) -> Result<()> {
        let metadata = std::fs::metadata(path)
            .with_context(|| format!("vmm_jail: look at the device {path}"))?;
        if !metadata.file_type().is_char_device() {
            bail!("vmm_jail: {path} is not a character device");
        }
        let relative = path_cstring(&self.add_parents(path)?)?;
        if !self.nodes.iter().any(|node| node.path == relative) {
            self.nodes.push(Node {
                path: relative,
                device: metadata.rdev(),
                owned,
            });
        }
        Ok(())
    }

    /// Between fork and exec, as root: the calling process becomes the VMM's
    /// user in the VMM's tree. Any failure fails the start.
    pub fn enter(&self) -> io::Result<()> {
        unsafe { self.build_tree().and_then(|()| self.drop_privileges()) }.map_err(
            |(step, error)| {
                // No allocation after the fork.
                unsafe {
                    libc::write(self.report.1.as_raw_fd(), step.as_ptr().cast(), step.len());
                }
                error
            },
        )
    }

    /// The step that failed, once the start has failed.
    pub fn failure(self) -> String {
        let (mut reader, writer) = self.report;
        drop(writer);
        let mut step = String::new();
        let _ = reader.read_to_string(&mut step);
        if step.is_empty() {
            return "vmm_jail: the program did not start in its tree".to_string();
        }
        format!("vmm_jail: {step}")
    }

    unsafe fn build_tree(&self) -> Step<()> {
        const NONE: *const libc::c_char = std::ptr::null();
        const NO_DATA: *const libc::c_void = std::ptr::null();
        let tmpfs = c_str!("tmpfs");

        check("unshare", libc::unshare(libc::CLONE_NEWNS))?;
        // Nothing of this tree reaches the host, and nothing of the host
        // stays mounted here once the old root is gone.
        check(
            "make the mounts private",
            libc::mount(
                NONE,
                c_str!("/"),
                NONE,
                libc::MS_REC | libc::MS_PRIVATE,
                NO_DATA,
            ),
        )?;
        libc::umask(0o022);
        check(
            "mount the root",
            libc::mount(
                tmpfs,
                self.root.as_ptr(),
                tmpfs,
                libc::MS_NOSUID | libc::MS_NOEXEC,
                c_str!("mode=0755,size=1m").cast(),
            ),
        )?;
        check("enter the root", libc::chdir(self.root.as_ptr()))?;
        for directory in &self.directories {
            check("make a directory", libc::mkdir(directory.as_ptr(), 0o755))?;
        }
        for bind in &self.binds {
            if bind.directory {
                check(
                    "make a mount point",
                    libc::mkdir(bind.target.as_ptr(), 0o755),
                )?;
            } else {
                let fd = check(
                    "make a mount point",
                    libc::open(
                        bind.target.as_ptr(),
                        libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC,
                        0o444,
                    ),
                )?;
                libc::close(fd);
            }
            check(
                "bind a path",
                libc::mount(
                    bind.source.as_ptr(),
                    bind.target.as_ptr(),
                    NONE,
                    libc::MS_BIND,
                    NO_DATA,
                ),
            )?;
            check(
                "limit a path",
                libc::mount(
                    NONE,
                    bind.target.as_ptr(),
                    NONE,
                    libc::MS_REMOUNT
                        | libc::MS_BIND
                        | libc::MS_NOSUID
                        | libc::MS_NODEV
                        | bind.flags,
                    NO_DATA,
                ),
            )?;
        }
        for node in &self.nodes {
            let path = node.path.as_ptr();
            let mode = if node.owned { 0o600 } else { 0o666 };
            check(
                "make a device",
                libc::mknod(path, libc::S_IFCHR | mode, node.device),
            )?;
            // Not the umask's mode.
            check("set a device's mode", libc::chmod(path, mode))?;
            if node.owned {
                check(
                    "give a device away",
                    libc::chown(path, self.user, self.user),
                )?;
            }
        }
        check(
            "mount the shared memory",
            libc::mount(
                tmpfs,
                c_str!("dev/shm"),
                tmpfs,
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                self.shm_options.as_ptr().cast(),
            ),
        )?;
        let here = c_str!(".");
        check(
            "change the root",
            libc::syscall(libc::SYS_pivot_root, here, here) as libc::c_int,
        )?;
        check(
            "leave the host's root",
            libc::umount2(here, libc::MNT_DETACH),
        )?;
        check("enter the new root", libc::chdir(c_str!("/")))?;
        if self.open {
            libc::umask(0o077);
            return Ok(());
        }
        check(
            "make the root read-only",
            libc::mount(
                NONE,
                c_str!("/"),
                NONE,
                libc::MS_REMOUNT
                    | libc::MS_BIND
                    | libc::MS_RDONLY
                    | libc::MS_NOSUID
                    | libc::MS_NOEXEC,
                NO_DATA,
            ),
        )?;
        libc::umask(0o077);
        Ok(())
    }

    unsafe fn drop_privileges(&self) -> Step<()> {
        if let Some(bytes) = self.memlock {
            let limit = libc::rlimit {
                rlim_cur: bytes,
                rlim_max: bytes,
            };
            check(
                "limit pinned memory",
                libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit),
            )?;
        }
        for capability in 0..64 {
            if libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) != 0 {
                let error = io::Error::last_os_error();
                // The kernel's last capability is behind us.
                if error.raw_os_error() == Some(libc::EINVAL) && capability > 0 {
                    break;
                }
                return Err(("drop the bounding set", error));
            }
        }
        check("setgroups", libc::setgroups(0, std::ptr::null()))?;
        check(
            "setresgid",
            libc::setresgid(self.user, self.user, self.user),
        )?;
        check(
            "setresuid",
            libc::setresuid(self.user, self.user, self.user),
        )?;
        // Version 3, this thread, two empty sets: the inheritable set does
        // not go with the user.
        let header: [u32; 2] = [0x2008_0522, 0];
        let data = [0u32; 6];
        check(
            "capset",
            libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) as libc::c_int,
        )?;
        check(
            "no new privileges",
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
        )?;
        Ok(())
    }
}

/// The tree of a running VMM that was kept open, as the shim reaches it. The
/// VMM's user can change nothing in it, so no path of it misleads the shim.
///
/// The tree is held, not found again by the VMM's pid: once the VMM ended, its
/// pid may be a process with the host's root.
#[derive(Debug)]
pub struct VmmTree {
    root: File,
    mounts: File,
    user: u32,
    disks: PathBuf,
    /// The files that a disk with a descriptor is made of, by that disk.
    /// Containers of one image share them.
    parts: Mutex<HashMap<String, Vec<String>>>,
}

impl VmmTree {
    /// `pid` is a VMM that was started and not yet waited for.
    pub fn new(pid: u32, user: &VmmUser) -> Result<Self> {
        Self::new_in(Path::new(DISK_DIR), pid, user)
    }

    fn new_in(disks: &Path, pid: u32, user: &VmmUser) -> Result<Self> {
        let root = format!("/proc/{pid}/root");
        let mounts = format!("/proc/{pid}/ns/mnt");
        Ok(Self {
            root: open_path(&root, libc::O_DIRECTORY)
                .with_context(|| format!("vmm_jail: open {root}"))?,
            mounts: File::open(&mounts).with_context(|| format!("vmm_jail: open {mounts}"))?,
            user: user.id(),
            disks: disks.to_path_buf(),
            parts: Mutex::default(),
        })
    }

    fn path(&self, path: &str) -> Result<PathBuf> {
        let relative = Path::new(path)
            .strip_prefix("/")
            .with_context(|| format!("vmm_jail: {path:?} is not absolute"))?;
        if !relative
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        {
            bail!("vmm_jail: {path:?} is not a plain path");
        }
        Ok(Path::new(&format!("/proc/self/fd/{}", self.root.as_raw_fd())).join(relative))
    }

    /// The disk at `path` on the host, at the same path in the tree, and none
    /// of the other disks beside it: the one node of a block device, the file
    /// itself for a file.
    pub fn add_disk(&self, path: &str, readonly: bool) -> Result<()> {
        self.remove_disk(path)?;
        self.add_disk_node(path, readonly)
    }

    fn add_disk_node(&self, path: &str, readonly: bool) -> Result<()> {
        let metadata =
            std::fs::metadata(path).with_context(|| format!("vmm_jail: look at {path}"))?;
        let kind = metadata.file_type();
        if !kind.is_block_device() && !kind.is_file() {
            bail!("vmm_jail: {path} is neither a block device nor a file");
        }
        let node = self.path(path)?;
        if let Some(parent) = node.parent() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)
                .with_context(|| format!("vmm_jail: make the directory of {path}"))?;
        }
        self.remove_node(path)?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o000)
            .open(&node)
            .with_context(|| format!("vmm_jail: make the place of {path}"))?;
        let mount = if kind.is_file() {
            owned_mount(
                Path::new(path),
                (metadata.uid(), self.user),
                (metadata.gid(), self.user),
                if readonly { libc::MOUNT_ATTR_RDONLY } else { 0 } | libc::MOUNT_ATTR_NODEV,
            )
        } else {
            // The VMM is the node's group and not its owner, who could change
            // the mode. To a disk that is only to be read it is neither: a
            // mount that is read-only does not keep a device from being written.
            let group = if readonly { 0 } else { self.user };
            shared_node(&self.disks, metadata.rdev())
                .and_then(|node| owned_mount(&node, (0, 0), (0, group), 0))
        }
        .with_context(|| format!("vmm_jail: map the owner of {path}"))?;
        attach_mount(&self.mounts, &mount, path)
            .with_context(|| format!("vmm_jail: put {path} in its place"))
    }

    /// A disk whose file at `path` only describes it: the VMM opens `parts`
    /// for what is in it, and only reads them.
    pub fn add_described_disk<'a>(
        &self,
        path: &str,
        readonly: bool,
        parts: impl IntoIterator<Item = &'a str>,
    ) -> Result<()> {
        self.add_disk(path, readonly)?;
        self.add_parts(path, parts)
            .map_err(|error| match self.remove_disk(path) {
                Ok(()) => error,
                Err(second) => error.context(format!("then: {second:#}")),
            })
    }

    fn add_parts<'a>(&self, path: &str, parts: impl IntoIterator<Item = &'a str>) -> Result<()> {
        let mut held = self.parts.lock().unwrap();
        for part in parts {
            if !held.values().flatten().any(|other| other == part) {
                self.add_disk_node(part, true)?;
            }
            let own = held.entry(path.to_string()).or_default();
            if !own.iter().any(|other| other == part) {
                own.push(part.to_string());
            }
        }
        Ok(())
    }

    /// Called before the disk is unmapped: its number may be another
    /// server's disk next.
    pub fn remove_disk(&self, path: &str) -> Result<()> {
        let mut held = self.parts.lock().unwrap();
        for part in held.remove(path).unwrap_or_default() {
            if !held.values().flatten().any(|other| *other == part) {
                self.remove_node(&part)?;
            }
        }
        self.remove_node(path)
    }

    fn remove_node(&self, path: &str) -> Result<()> {
        match std::fs::remove_file(self.path(path)?) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                Err(error).with_context(|| format!("vmm_jail: remove the node of {path}"))
            }
            _ => Ok(()),
        }
    }
}

fn check_call(result: libc::c_long) -> io::Result<libc::c_int> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result as libc::c_int)
}

/// The node of the block device `device` that all VMMs of this host have.
///
/// Cloud Hypervisor locks its disks, and the kernel keeps such a lock with the
/// inode of the node, not with the device: were each VMM given a node of its
/// own, two of them could write one file system and neither would be told. The
/// node stays when no VMM has the disk, so that there is never a second one.
/// Others may read it, and only root gets to it other than by a VMM's tree.
fn shared_node(directory: &Path, device: libc::dev_t) -> Result<PathBuf> {
    match DirBuilder::new().mode(0o700).create(directory) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
            return Err(error).with_context(|| format!("create {directory:?}"));
        }
        _ => {}
    }
    let path = directory.join(format!("{}:{}", libc::major(device), libc::minor(device)));
    let name = path_cstring(&path)?;
    if unsafe { libc::mknod(name.as_ptr(), libc::S_IFBLK, device) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error).with_context(|| format!("make the node {path:?}"));
        }
    }
    // Also of one that is there: who made it may have died before this.
    if unsafe { libc::chmod(name.as_ptr(), 0o664) } != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("set the mode of {path:?}"));
    }
    let metadata = std::fs::symlink_metadata(&path).with_context(|| format!("look at {path:?}"))?;
    if !metadata.file_type().is_block_device() || metadata.rdev() != device {
        bail!("{path:?} is not the node of its device");
    }
    Ok(path)
}

/// A mount of the file `path` alone, in which the owner and the group are
/// others than on the host: (there, in the mount).
fn owned_mount(path: &Path, uid: (u32, u32), gid: (u32, u32), attributes: u64) -> Result<OwnedFd> {
    let name = path_cstring(path)?;
    let flags = libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC;
    let mount = unsafe {
        OwnedFd::from_raw_fd(
            check_call(libc::syscall(
                libc::SYS_open_tree,
                libc::AT_FDCWD,
                name.as_ptr(),
                flags,
            ))
            .context("open_tree")?,
        )
    };
    let owners = owner_map(uid, gid)?;
    let set = attributes;
    let mut attributes: libc::mount_attr = unsafe { std::mem::zeroed() };
    attributes.attr_set =
        libc::MOUNT_ATTR_IDMAP | libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NOEXEC | set;
    // /run is mounted nodev.
    attributes.attr_clr = libc::MOUNT_ATTR_NODEV & !set;
    attributes.userns_fd = owners.as_raw_fd() as u64;
    check_call(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            mount.as_raw_fd(),
            c_str!(""),
            libc::AT_EMPTY_PATH,
            &attributes as *const libc::mount_attr,
            std::mem::size_of::<libc::mount_attr>(),
        )
    })
    .context("mount_setattr")?;
    Ok(mount)
}

/// A user namespace that says who `uid` and `gid` are: (there, here). A
/// process has to make it, and only for as long as it takes to open it.
fn owner_map(uid: (u32, u32), gid: (u32, u32)) -> Result<File> {
    let mut ready = [0; 2];
    let mut done = [0; 2];
    check_call(unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) } as _).context("pipe")?;
    let ready = unsafe { ready.map(|fd| OwnedFd::from_raw_fd(fd)) };
    check_call(unsafe { libc::pipe2(done.as_mut_ptr(), libc::O_CLOEXEC) } as _).context("pipe")?;
    let done = unsafe { done.map(|fd| OwnedFd::from_raw_fd(fd)) };
    let child = check_call(unsafe { libc::fork() } as _).context("fork")?;
    if child == 0 {
        // Only system calls: the shim has other threads.
        unsafe {
            let mut byte = [0u8; 1];
            libc::close(done[1].as_raw_fd());
            let made = libc::unshare(libc::CLONE_NEWUSER);
            if made == 0 {
                libc::write(ready[1].as_raw_fd(), byte.as_ptr().cast(), 1);
                libc::read(done[0].as_raw_fd(), byte.as_mut_ptr().cast(), 1);
            }
            libc::_exit(made);
        }
    }
    let [ready, writer] = ready;
    drop(writer);
    let map = || -> Result<File> {
        let mut byte = [0u8; 1];
        File::from(ready)
            .read_exact(&mut byte)
            .context("make a user namespace")?;
        std::fs::write(
            format!("/proc/{child}/uid_map"),
            format!("{} {} 1", uid.0, uid.1),
        )
        .context("map the user")?;
        std::fs::write(
            format!("/proc/{child}/gid_map"),
            format!("{} {} 1", gid.0, gid.1),
        )
        .context("map the group")?;
        File::open(format!("/proc/{child}/ns/user")).context("open the user namespace")
    };
    let mapped = map();
    drop(done);
    unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) };
    mapped
}

/// Puts `mount` at `path` of the mount namespace `mounts`, from a thread that
/// ends with it: a thread does not leave a namespace it shares a root with.
fn attach_mount(mounts: &File, mount: &OwnedFd, path: &str) -> Result<()> {
    let target = path_cstring(Path::new(path))?;
    std::thread::scope(|scope| {
        scope
            .spawn(|| -> Result<()> {
                unsafe {
                    check_call(libc::unshare(libc::CLONE_FS) as _).context("unshare")?;
                    check_call(libc::setns(mounts.as_raw_fd(), libc::CLONE_NEWNS) as _)
                        .context("setns")?;
                    check_call(libc::syscall(
                        libc::SYS_move_mount,
                        mount.as_raw_fd(),
                        c_str!(""),
                        libc::AT_FDCWD,
                        target.as_ptr(),
                        MOVE_MOUNT_F_EMPTY_PATH,
                    ))
                    .context("move_mount")?;
                }
                Ok(())
            })
            .join()
            .map_err(|_| anyhow!("vmm_jail: the mounting thread panicked"))?
    })
}

/// A socket the VMM made. Its directory is the VMM's, which may have put
/// anything at the name: a link to a socket of the host's is not followed.
pub struct VmmSocket(File);

impl VmmSocket {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = open_path(path, libc::O_NOFOLLOW)?;
        if !file.metadata()?.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("vmm_jail: {path:?} is not a socket"),
            ));
        }
        Ok(Self(file))
    }

    /// The path to connect to, while this value lives.
    pub fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd()))
    }
}

/// `user` opens the tap `name` of the network namespace this thread is in.
pub fn give_tap(name: &str, user: &VmmUser) -> Result<()> {
    // _IOW('T', 204, int)
    const TUNSETOWNER: libc::c_ulong = 0x4004_54cc;
    for tap in crate::utils::open_named_tuntap(name, 1)? {
        let id = user.id() as libc::c_ulong;
        if unsafe { libc::ioctl(tap.as_raw_fd(), TUNSETOWNER as _, id) } != 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("vmm_jail: give the tap {name} away"));
        }
    }
    Ok(())
}

/// Changes the owner of the file itself, never of what a link names.
fn give_away(path: impl AsRef<Path>, user: u32) -> Result<()> {
    let path = path.as_ref();
    let name = path_cstring(path)?;
    if unsafe { libc::lchown(name.as_ptr(), user, user) } != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("vmm_jail: give {path:?} away"));
    }
    Ok(())
}

fn path_cstring(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("vmm_jail: {path:?} is not a path"))
}

/// The name of a step with its error, for `report`.
type Step<T> = std::result::Result<T, (&'static str, io::Error)>;

fn check(step: &'static str, result: libc::c_int) -> Step<libc::c_int> {
    if result < 0 {
        return Err((step, io::Error::last_os_error()));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::Permissions;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    use serial_test::serial;

    // Serial: until it execs, another test's child has this one's locks.
    #[test]
    #[serial]
    fn a_user_is_one_vmms() {
        let directory = tempfile::tempdir().unwrap();
        let first = VmmUser::allocate_in(directory.path(), "nova-a", 2).unwrap();
        let second = VmmUser::allocate_in(directory.path(), "nova-a", 2).unwrap();
        assert_ne!(first.id(), second.id());
        assert!(VmmUser::allocate_in(directory.path(), "nova-a", 2).is_err());
        let id = first.id();
        assert!((USER_BASE..USER_BASE + USER_COUNT).contains(&id));
        drop(first);
        let again = VmmUser::allocate_in(directory.path(), "nova-a", 2).unwrap();
        assert_eq!(again.id(), id);
    }

    #[test]
    #[serial]
    fn a_running_vmm_keeps_its_user_without_the_shim() {
        let directory = tempfile::tempdir().unwrap();
        let user = VmmUser::allocate_in(directory.path(), "nova-a", 1).unwrap();
        user.inherit().unwrap();
        let mut vmm = Command::new("sleep").arg("60").spawn().unwrap();
        user.inherited().unwrap();
        drop(user);
        assert!(VmmUser::allocate_in(directory.path(), "nova-a", 1).is_err());
        vmm.kill().unwrap();
        vmm.wait().unwrap();
        VmmUser::allocate_in(directory.path(), "nova-a", 1).unwrap();
    }

    fn jail(directory: &Path, user: &VmmUser) -> VmmJail {
        // A shell stands for the VMM; unlike one, it needs its libraries.
        let mut jail = VmmJail::new(&directory.join("vmm"), user, "/usr").unwrap();
        for libraries in ["/lib", "/lib64"] {
            if Path::new(libraries).exists() {
                jail.add_bind(libraries, libc::MS_RDONLY).unwrap();
            }
        }
        jail
    }

    fn can_jail() -> bool {
        (unsafe { libc::geteuid() }) == 0 && Path::new("/dev/kvm").exists()
    }

    #[test]
    #[serial]
    fn the_vmm_has_its_own_tree_and_no_privilege() {
        if !can_jail() {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let secret = directory.path().join("secret");
        std::fs::write(&secret, "x").unwrap();
        let image = directory.path().join("image");
        std::fs::write(&image, "guest image").unwrap();
        let user = VmmUser::allocate_in(directory.path(), "nova-a", 8).unwrap();
        let mut jail = jail(directory.path(), &user);
        jail.add_read_only(image.to_str().unwrap()).unwrap();
        let script = format!(
            "t() {{ if eval \"$2\" 2>/dev/null; then echo \"$1 yes\"; else echo \"$1 no\"; fi; }}
             t image '[ \"$(cat {image})\" = \"guest image\" ]'
             t image-written 'true >{image}'
             t image-read-write 'true <>{image}'
             t secret '[ -e {secret} ]'
             t etc '[ -e /etc ]'
             t proc '[ -e /proc/1 ]'
             t sys '[ -e /sys ]'
             t run '[ -e /run ]'
             t root-written 'true >/x'
             t dev-written 'true >/dev/x'
             t shm 'true >/dev/shm/x'
             t kvm 'true <>/dev/kvm'
             t random 'head -c 1 /dev/urandom >/dev/null'
             echo end; read x",
            image = image.display(),
            secret = secret.display(),
        );
        let mut command = Command::new("/usr/bin/sh");
        command.args(["-c", &script]);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let jail = std::sync::Arc::new(jail);
        let inner = jail.clone();
        unsafe { command.pre_exec(move || inner.enter()) };
        let spawned = command.spawn();
        drop(command);
        let mut vmm = match spawned {
            Ok(vmm) => vmm,
            Err(error) => panic!(
                "{}: {error}",
                std::sync::Arc::into_inner(jail).unwrap().failure()
            ),
        };
        let mut seen = Vec::new();
        for line in BufReader::new(vmm.stdout.take().unwrap()).lines() {
            let line = line.unwrap();
            if line == "end" {
                break;
            }
            seen.push(line);
        }
        let status = std::fs::read_to_string(format!("/proc/{}/status", vmm.id())).unwrap();
        let mounts = std::fs::read_to_string(format!("/proc/{}/mountinfo", vmm.id())).unwrap();
        vmm.stdin.take().unwrap().write_all(b"\n").unwrap();
        vmm.wait().unwrap();
        assert_eq!(
            seen,
            [
                "image yes",
                "image-written no",
                "image-read-write no",
                "secret no",
                "etc no",
                "proc no",
                "sys no",
                "run no",
                "root-written no",
                "dev-written no",
                "shm yes",
                "kvm yes",
                "random yes",
            ]
        );
        let field = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .unwrap()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        };
        let id = user.id().to_string();
        assert_eq!(field("Uid:"), [id.as_str(); 4].join(" "));
        assert_eq!(field("Gid:"), [id.as_str(); 4].join(" "));
        assert_eq!(field("Groups:"), "");
        for set in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
            assert_eq!(field(set), "0000000000000000", "{}", set);
        }
        assert_eq!(field("NoNewPrivs:"), "1");
        // The root, the shared memory, the image, /usr and the libraries.
        assert!(mounts.lines().count() <= 6, "{}", mounts);
        // The host does not see what is mounted for the VMM.
        assert_eq!(
            std::fs::read_dir(directory.path().join("vmm"))
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    #[serial]
    fn a_running_vmm_gets_one_disk_and_loses_it() {
        if !can_jail() {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let disk = directory.path().join("disks/volume-a");
        std::fs::create_dir(directory.path().join("disks")).unwrap();
        let name = path_cstring(&disk).unwrap();
        let device = libc::makedev(7, 250);
        unsafe { libc::mknod(name.as_ptr(), libc::S_IFBLK | 0o600, device) };
        let sockets = directory.path().join("run");
        let user = VmmUser::allocate_in(directory.path(), "nova-a", 8).unwrap();
        let mut jail = jail(directory.path(), &user);
        jail.keep_open();
        jail.add_socket_directory(sockets.to_str().unwrap())
            .unwrap();
        let script = format!(
            "while read x; do
             [ -b {disk} ] && [ -r {disk} ] && [ -w {disk} ] && echo disk || echo none
             (true >/x) 2>/dev/null && echo written || echo kept
             (rm -f {disk}) 2>/dev/null; [ -e {disk} ] && echo stays || echo gone
             (true >{sockets}/s) 2>/dev/null && echo sockets || echo refused
             stat -c %d:%i {disk} 2>/dev/null || echo none
             done",
            disk = disk.display(),
            sockets = sockets.display(),
        );
        let mut command = Command::new("/usr/bin/sh");
        command.args(["-c", &script]);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        unsafe { command.pre_exec(move || jail.enter()) };
        let mut vmm = command.spawn().unwrap();
        let mut orders = vmm.stdin.take().unwrap();
        let mut lines = BufReader::new(vmm.stdout.take().unwrap()).lines();
        let mut ask = || {
            orders.write_all(b"\n").unwrap();
            [(); 5].map(|()| lines.next().unwrap().unwrap())
        };
        let nodes = directory.path().join("nodes");
        let tree = VmmTree::new_in(&nodes, vmm.id(), &user).unwrap();
        let path = disk.to_str().unwrap();
        assert_eq!(ask()[..4], ["none", "kept", "gone", "sockets"]);
        tree.add_disk(path, false).unwrap();
        // Twice is once: an attach that is tried again.
        tree.add_disk(path, false).unwrap();
        assert_eq!(ask()[..4], ["disk", "kept", "stays", "sockets"]);
        // The locks of the VMMs meet only on one inode: whoever has this device,
        // by whatever name and to read or to write, has the same.
        let inode = ask()[4].clone();
        let node = std::fs::metadata(nodes.join("7:250")).unwrap();
        assert_eq!(inode, format!("{}:{}", node.dev(), node.ino()));
        tree.add_disk(path, true).unwrap();
        assert_eq!(ask()[4], inode);
        assert_eq!(ask()[..4], ["none", "kept", "stays", "sockets"]);
        tree.remove_disk(path).unwrap();
        tree.remove_disk(path).unwrap();
        assert_eq!(ask()[..4], ["none", "kept", "gone", "sockets"]);
        assert!(disk.exists());
        assert!(tree.add_disk("/dev/../dev/null", false).is_err());
        assert!(tree.add_disk("/dev/null", false).is_err());

        // The VMM's directory is not to be trusted.
        std::os::unix::fs::symlink("/run/systemd/notify", sockets.join("link")).unwrap();
        assert!(VmmSocket::open(&sockets.join("link")).is_err());
        assert!(VmmSocket::open(&sockets.join("s")).is_err());
        let listener = std::os::unix::net::UnixListener::bind(sockets.join("vm.sock")).unwrap();
        let socket = VmmSocket::open(&sockets.join("vm.sock")).unwrap();
        std::os::unix::net::UnixStream::connect(socket.path()).unwrap();
        listener.accept().unwrap();
        vmm.kill().unwrap();
        vmm.wait().unwrap();
        tree.remove_disk(path).unwrap();
        assert!(disk.exists());
    }

    #[test]
    #[serial]
    fn a_file_is_a_disk_of_the_vmms_and_keeps_its_owner() {
        if !can_jail() {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        // A root of the snapshotter's: its own, for nobody else, by a link.
        let images = directory.path().join("images");
        std::fs::create_dir(&images).unwrap();
        for name in ["root", "other"] {
            std::fs::write(images.join(name), "host\n").unwrap();
            std::fs::set_permissions(images.join(name), Permissions::from_mode(0o600)).unwrap();
        }
        let disk = directory.path().join("disks/root");
        std::fs::create_dir(directory.path().join("disks")).unwrap();
        std::os::unix::fs::symlink(images.join("root"), &disk).unwrap();
        let path = disk.to_str().unwrap();
        let user = VmmUser::allocate_in(directory.path(), "nova-a", 8).unwrap();
        let mut jail = jail(directory.path(), &user);
        jail.keep_open();
        let script = format!(
            "while read x; do
             read text <{path} && echo $text || echo nothing
             (echo guest >{path}) 2>/dev/null && echo written || echo kept
             [ -O {path} ] && echo owned || echo foreign
             [ -e {images} ] && echo leaked || echo alone
             done 2>/dev/null",
            images = images.display(),
        );
        let mut command = Command::new("/usr/bin/sh");
        command.args(["-c", &script]);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        unsafe { command.pre_exec(move || jail.enter()) };
        let mut vmm = command.spawn().unwrap();
        let mut orders = vmm.stdin.take().unwrap();
        let mut lines = BufReader::new(vmm.stdout.take().unwrap()).lines();
        let mut ask = || {
            orders.write_all(b"\n").unwrap();
            [(); 4].map(|()| lines.next().unwrap().unwrap())
        };
        let tree = VmmTree::new_in(directory.path(), vmm.id(), &user).unwrap();
        tree.add_disk(path, true).unwrap();
        assert_eq!(ask(), ["host", "kept", "owned", "alone"]);
        tree.add_disk(path, false).unwrap();
        assert_eq!(ask(), ["host", "written", "owned", "alone"]);
        tree.remove_disk(path).unwrap();
        assert_eq!(ask()[0], "nothing");
        let root = std::fs::metadata(images.join("root")).unwrap();
        assert_eq!((root.uid(), root.mode() & 0o777), (0, 0o600));
        assert_eq!(std::fs::read(images.join("root")).unwrap(), b"guest\n");
        assert_eq!(std::fs::read(images.join("other")).unwrap(), b"host\n");
        vmm.kill().unwrap();
        vmm.wait().unwrap();
    }

    #[test]
    #[serial]
    fn a_described_disk_brings_its_parts_and_shares_them() {
        if !can_jail() {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let file = |name: &str| {
            let path = directory.path().join(name);
            std::fs::write(&path, format!("{name}\n")).unwrap();
            path.to_str().unwrap().to_string()
        };
        let [first, second, base, top] = ["first", "second", "base", "top"].map(file);
        let user = VmmUser::allocate_in(directory.path(), "nova-a", 8).unwrap();
        let mut jail = jail(directory.path(), &user);
        jail.keep_open();
        let script = format!(
            "while read x; do for f in {first} {second} {base} {top}; do
             read text <$f && echo $text || echo nothing
             (echo guest >$f) && echo written || echo kept
             done; done 2>/dev/null"
        );
        let mut command = Command::new("/usr/bin/sh");
        command.args(["-c", &script]);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        unsafe { command.pre_exec(move || jail.enter()) };
        let mut vmm = command.spawn().unwrap();
        let mut orders = vmm.stdin.take().unwrap();
        let mut lines = BufReader::new(vmm.stdout.take().unwrap()).lines();
        let mut ask = || {
            orders.write_all(b"\n").unwrap();
            [(); 4].map(|()| {
                let text = lines.next().unwrap().unwrap();
                assert_eq!(lines.next().unwrap().unwrap(), "kept");
                text
            })
        };
        let tree = VmmTree::new_in(directory.path(), vmm.id(), &user).unwrap();
        // One file may be more than one extent.
        let parts = [base.as_str(), base.as_str(), top.as_str()];
        tree.add_described_disk(&first, true, parts).unwrap();
        assert_eq!(ask(), ["first", "nothing", "base", "top"]);
        tree.add_described_disk(&second, true, [base.as_str()])
            .unwrap();
        tree.remove_disk(&first).unwrap();
        assert_eq!(ask(), ["nothing", "second", "base", "nothing"]);
        tree.remove_disk(&second).unwrap();
        assert_eq!(ask(), ["nothing"; 4]);
        // What cannot be had leaves nothing behind.
        assert!(tree
            .add_described_disk(&first, true, [base.as_str(), "/no/such/layer"])
            .is_err());
        assert_eq!(ask(), ["nothing"; 4]);
        vmm.kill().unwrap();
        vmm.wait().unwrap();
    }

    #[test]
    #[serial]
    fn a_failed_step_is_named_and_starts_nothing() {
        if !can_jail() {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let user = VmmUser::allocate_in(directory.path(), "nova-a", 8).unwrap();
        let jail = std::sync::Arc::new(jail(directory.path(), &user));
        std::fs::remove_dir(directory.path().join("vmm")).unwrap();
        let inner = jail.clone();
        let mut command = Command::new("/usr/bin/sh");
        unsafe { command.pre_exec(move || inner.enter()) };
        command.spawn().unwrap_err();
        drop(command);
        assert_eq!(
            std::sync::Arc::into_inner(jail).unwrap().failure(),
            "vmm_jail: mount the root"
        );
    }

    #[test]
    #[serial]
    fn only_paths_and_pci_addresses_are_taken() {
        let directory = tempfile::tempdir().unwrap();
        let user = VmmUser::allocate_in(directory.path(), "nova-a", 8).unwrap();
        if !can_jail() {
            return;
        }
        let mut jail = jail(directory.path(), &user);
        assert!(jail.add_read_only("relative").is_err());
        assert!(jail.add_read_only("/no/such/file").is_err());
        assert!(jail.add_read_only("/dev/null").is_err());
        assert!(jail.add_device("/usr").is_err());
        for address in ["", "../0000:00:00.0", "0000:ff:1f.7/x", "0000:ff:1f.7"] {
            assert!(jail.add_vfio(address).is_err(), "{}", address);
        }
    }
}
