// Copyright (c) 2026 fivetime
//
// SPDX-License-Identifier: Apache-2.0
//

//! The terminal of a container's process.
//!
//! A pty is known by a path only in the devpts instance it was allocated
//! from, and a container has an instance of its own. One allocated by the
//! agent works as a terminal and has no name in the container: ttyname(3)
//! fails there, tty(1) says "not a tty", and screen(1) refuses to start.
//!
//! So the process allocates its pty itself, once it is in the container's
//! root filesystem, makes it its stdio, and sends the master to the agent.

use std::fs;
use std::io::{IoSlice, IoSliceMut};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use nix::errno::Errno;
use nix::fcntl::{self, OFlag};
use nix::mount::{mount, MsFlags};
use nix::sys::socket::{
    self, AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType,
};
use nix::sys::stat::{self, Mode};

const DEV_PTS: &str = "/dev/pts";
const DEV_CONSOLE: &str = "/dev/console";

const DEVPTS_SUPER_MAGIC: u64 = 0x1cd1;

/// The device number of every devpts instance's ptmx.
const PTMX_MAJOR: u64 = 5;
const PTMX_MINOR: u64 = 2;

struct ContainerPty {
    master: OwnedFd,
    slave: OwnedFd,
    number: u32,
}

/// The two ends the master travels over: the agent's, closed on exec, and
/// the process's.
pub fn pty_channel() -> Result<(OwnedFd, OwnedFd)> {
    let (agent, process) = socket::socketpair(
        AddressFamily::Unix,
        SockType::Datagram,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .context("create the socket for the pty")?;
    fcntl::fcntl(&process, fcntl::FcntlArg::F_SETFD(fcntl::FdFlag::empty()))
        .context("keep the socket for the pty across exec")?;

    Ok((agent, process))
}

/// Replaces the stdio of this process, which is in the container's root
/// filesystem, by a pty of the container's, and sends the master over
/// `channel`. The container's init also gets it as /dev/console.
///
/// None of it is needed to run the process. Without a pty from here it
/// keeps the stdio it has, and the agent, which gets nothing, keeps the
/// other end of that.
pub fn enter_container_pty(channel: OwnedFd, init: bool) -> Result<()> {
    let pty = open_container_pty(Path::new(DEV_PTS))?;

    send_fd(&channel, &pty.master)?;

    for stdio in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        Errno::result(unsafe { libc::dup2(pty.slave.as_raw_fd(), stdio) })
            .context("make the pty the stdio")?;
    }

    if init {
        bind_console(&pty, Path::new(DEV_PTS), Path::new(DEV_CONSOLE))?;
    }

    Ok(())
}

/// The master the process sent, if it sent one. To be called once the
/// process is known to be past enter_container_pty(): it does not wait.
pub fn receive_container_pty(channel: OwnedFd) -> Result<Option<OwnedFd>> {
    let mut byte = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut byte)];
    let mut space = nix::cmsg_space!(RawFd);
    let flags = MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_CMSG_CLOEXEC;

    let message =
        match socket::recvmsg::<()>(channel.as_raw_fd(), &mut iov, Some(&mut space), flags) {
            Ok(message) => message,
            // Nothing sent, with the other end open or closed.
            Err(Errno::EAGAIN) | Err(Errno::ECONNRESET) => return Ok(None),
            Err(e) => return Err(anyhow!(e).context("receive the pty")),
        };

    let mut master = None;
    for control in message.cmsgs().context("read the message with the pty")? {
        if let ControlMessageOwned::ScmRights(fds) = control {
            for fd in fds {
                // Owned from here on: any but the last is closed.
                master = Some(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }

    Ok(master)
}

/// Another descriptor of the process's end of the pty.
///
/// When none is open, reading the master fails with EIO, which ends the output
/// of the process for good. An init like systemd does close its stdio, and
/// opens /dev/console only to write to it. So the agent keeps one of these for
/// as long as the init runs.
pub fn open_slave(master: &OwnedFd) -> Result<OwnedFd> {
    // By the master, not by the path, so that it is the other end of this
    // pty whatever is mounted over it.
    let slave = Errno::result(unsafe {
        libc::ioctl(
            master.as_raw_fd(),
            libc::TIOCGPTPEER as _,
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    })
    .context("open the other end of the pty")?;

    Ok(unsafe { OwnedFd::from_raw_fd(slave) })
}

fn send_fd(channel: &OwnedFd, fd: &OwnedFd) -> Result<()> {
    let fds = [fd.as_raw_fd()];
    socket::sendmsg::<()>(
        channel.as_raw_fd(),
        &[IoSlice::new(&[0u8])],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::MSG_DONTWAIT,
        None,
    )
    .context("send the pty")?;

    Ok(())
}

fn open_container_pty(devpts: &Path) -> Result<ContainerPty> {
    let ptmx = devpts.join("ptmx");
    let master = fcntl::open(
        &ptmx,
        OFlag::O_RDWR | OFlag::O_NOCTTY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("open {}", ptmx.display()))?;
    check_ptmx(&master).with_context(|| format!("{} is not a ptmx", ptmx.display()))?;

    let unlock: libc::c_int = 0;
    Errno::result(unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK as _, &unlock) })
        .context("unlock the pty")?;

    let mut number: libc::c_uint = 0;
    Errno::result(unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN as _, &mut number) })
        .context("get the number of the pty")?;

    let slave = open_slave(&master)?;

    Ok(ContainerPty {
        master,
        slave,
        number,
    })
}

/// The container's filesystem is its tenant's: what is at /dev/pts/ptmx
/// may be anything.
fn check_ptmx(fd: &OwnedFd) -> Result<()> {
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    Errno::result(unsafe { libc::fstatfs(fd.as_raw_fd(), &mut fs) })?;
    if fs.f_type as u64 != DEVPTS_SUPER_MAGIC {
        return Err(anyhow!("not on a devpts"));
    }

    let rdev = stat::fstat(fd.as_fd())?.st_rdev;
    if (stat::major(rdev), stat::minor(rdev)) != (PTMX_MAJOR, PTMX_MINOR) {
        return Err(anyhow!("not the multiplexer"));
    }

    Ok(())
}

/// Makes the pty the container's /dev/console, as runc does. A console the
/// image or the spec brought stays.
fn bind_console(pty: &ContainerPty, devpts: &Path, console: &Path) -> Result<()> {
    match fcntl::open(
        console,
        OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::S_IRUSR | Mode::S_IWUSR,
    ) {
        Ok(_) => (),
        Err(Errno::EEXIST) => return Ok(()),
        Err(e) => return Err(anyhow!(e).context(format!("create {}", console.display()))),
    }

    if let Err(e) = mount(
        Some(&devpts.join(pty.number.to_string())),
        console,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    ) {
        let _ = fs::remove_file(console);
        return Err(anyhow!(e).context(format!("bind the pty to {}", console.display())));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::mount::{umount2, MntFlags};
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt;
    use tempfile::tempdir;
    use test_utils::skip_if_not_root;

    fn mount_devpts(dir: &Path) {
        mount(
            Some("devpts"),
            dir,
            Some("devpts"),
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            Some("newinstance,ptmxmode=0666,mode=0620"),
        )
        .unwrap();
    }

    #[test]
    fn test_container_pty_is_of_the_container() {
        skip_if_not_root!();

        let dir = tempdir().unwrap();
        mount_devpts(dir.path());
        defer!(umount2(dir.path(), MntFlags::MNT_DETACH).unwrap());

        let pty = open_container_pty(dir.path()).unwrap();

        // It has a name there, which is what ttyname(3) looks for.
        let named = fs::metadata(dir.path().join(pty.number.to_string())).unwrap();
        let slave = stat::fstat(&pty.slave).unwrap();
        assert_eq!(named.rdev(), slave.st_rdev);
        assert_eq!(named.dev(), slave.st_dev);

        // And it carries what is written.
        let mut slave = File::from(pty.slave);
        slave.write_all(b"hello").unwrap();
        let mut got = [0u8; 5];
        File::from(pty.master).read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello");
    }

    #[test]
    fn test_output_outlives_the_stdio_of_init() {
        skip_if_not_root!();

        let dir = tempdir().unwrap();
        mount_devpts(dir.path());
        defer!(umount2(dir.path(), MntFlags::MNT_DETACH).unwrap());

        let pty = open_container_pty(dir.path()).unwrap();
        let path = dir.path().join(pty.number.to_string());
        let held = open_slave(&pty.master).unwrap();
        // So that a failure is an error, not a test that hangs.
        fcntl::fcntl(&pty.master, fcntl::FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();
        let mut master = File::from(pty.master);
        let mut got = [0u8; 5];

        // Init closes what it has, and opens the terminal to write to it.
        drop(pty.slave);
        let error = master.read(&mut got).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EAGAIN));
        fs::write(&path, b"hello").unwrap();
        master.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello");

        // A getty hangs it up first, which is for all that have it open.
        let getty = File::options().read(true).write(true).open(&path).unwrap();
        Errno::result(unsafe { libc::ioctl(getty.as_raw_fd(), libc::TIOCVHANGUP as _) }).unwrap();
        drop(getty);
        fs::write(&path, b"login").unwrap();
        master.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"login");

        // Once init has exited the output ends, after what is left of it.
        fs::write(&path, b"bye..").unwrap();
        drop(held);
        master.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"bye..");
        let error = master.read(&mut got).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
    }

    #[test]
    fn test_container_pty_refuses_what_is_no_devpts() {
        let dir = tempdir().unwrap();
        assert!(open_container_pty(dir.path()).is_err());

        File::create(dir.path().join("ptmx")).unwrap();
        assert!(open_container_pty(dir.path()).is_err());

        fs::remove_file(dir.path().join("ptmx")).unwrap();
        std::os::unix::fs::symlink("/dev/pts/ptmx", dir.path().join("ptmx")).unwrap();
        assert!(open_container_pty(dir.path()).is_err());
    }

    #[test]
    fn test_bind_console() {
        skip_if_not_root!();

        let dir = tempdir().unwrap();
        let devpts = dir.path().join("pts");
        fs::create_dir(&devpts).unwrap();
        mount_devpts(&devpts);
        defer!(umount2(&devpts, MntFlags::MNT_DETACH).unwrap());
        let pty = open_container_pty(&devpts).unwrap();

        let console = dir.path().join("console");
        bind_console(&pty, &devpts, &console).unwrap();
        let bound = fs::metadata(&console).unwrap().rdev();
        umount2(&console, MntFlags::MNT_DETACH).unwrap();
        assert_eq!(bound, stat::fstat(&pty.slave).unwrap().st_rdev);

        // One that is there is left alone.
        fs::write(&console, "theirs").unwrap();
        bind_console(&pty, &devpts, &console).unwrap();
        assert_eq!(fs::read_to_string(&console).unwrap(), "theirs");
    }

    #[test]
    fn test_pty_channel() {
        // What is sent arrives, as another descriptor of the same file.
        let (agent, process) = pty_channel().unwrap();
        let sent = OwnedFd::from(File::open("/dev/null").unwrap());
        send_fd(&process, &sent).unwrap();
        drop(process);
        let got = receive_container_pty(agent).unwrap().unwrap();
        assert_ne!(got.as_raw_fd(), sent.as_raw_fd());
        assert_eq!(
            stat::fstat(&got).unwrap().st_rdev,
            stat::fstat(&sent).unwrap().st_rdev
        );
        let flags = fcntl::fcntl(&got, fcntl::FcntlArg::F_GETFD).unwrap();
        assert_eq!(flags, libc::FD_CLOEXEC);

        // Nothing sent is no error, and no wait.
        let (agent, process) = pty_channel().unwrap();
        assert!(receive_container_pty(agent).unwrap().is_none());
        drop(process);
        let (agent, process) = pty_channel().unwrap();
        drop(process);
        assert!(receive_container_pty(agent).unwrap().is_none());
    }
}
