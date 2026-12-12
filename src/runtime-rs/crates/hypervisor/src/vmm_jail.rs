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

use std::ffi::CString;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};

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
    executable: bool,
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
            report: std::io::pipe().context("vmm_jail: the report's pipe")?,
        };
        jail.add_bind(program, true)?;
        jail.add_directory(Path::new("dev/shm"))?;
        jail.add_device("/dev/null")?;
        jail.add_device("/dev/urandom")?;
        jail.add_owned_device("/dev/kvm")?;
        Ok(jail)
    }

    /// A file or directory of the host the VMM reads at the same path.
    pub fn add_read_only(&mut self, path: &str) -> Result<()> {
        self.add_bind(path, false)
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

    fn add_bind(&mut self, path: &str, executable: bool) -> Result<()> {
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
        if !metadata.is_file() && !metadata.is_dir() {
            bail!("vmm_jail: {path} is neither a file nor a directory");
        }
        let relative = self.add_parents(path)?;
        self.binds.push(Bind {
            source,
            target: path_cstring(&relative)?,
            directory: metadata.is_dir(),
            executable,
        });
        Ok(())
    }

    fn add_node(&mut self, path: &str, owned: bool) -> Result<()> {
        use std::os::unix::fs::FileTypeExt;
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
            let noexec = if bind.executable { 0 } else { libc::MS_NOEXEC };
            check(
                "make a path read-only",
                libc::mount(
                    NONE,
                    bind.target.as_ptr(),
                    NONE,
                    libc::MS_REMOUNT
                        | libc::MS_BIND
                        | libc::MS_RDONLY
                        | libc::MS_NOSUID
                        | libc::MS_NODEV
                        | noexec,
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
    use std::io::{BufRead, BufReader, Write};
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
                jail.add_bind(libraries, true).unwrap();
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
        assert_eq!(field("Uid:"), vec![id.as_str(); 4].join(" "));
        assert_eq!(field("Gid:"), vec![id.as_str(); 4].join(" "));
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
