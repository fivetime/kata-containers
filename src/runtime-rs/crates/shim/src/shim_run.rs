// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use std::{
    fs,
    os::unix::{
        fs::MetadataExt,
        io::{BorrowedFd, RawFd},
    },
    path::Path,
    thread,
    time::Duration,
};

use anyhow::{Context, Result};
use kata_sys_util::spec::get_bundle_path;
use nix::fcntl::{fcntl, FcntlArg, FdFlag};

use crate::{
    logger,
    shim::{socket_path, ShimExecutor, ENV_KATA_RUNTIME_BIND_FD},
    Error,
};

const INIT_COMM: &str = "/proc/1/comm";
// What the kernel keeps of "systemd-shutdown", which is one character too long.
const SYSTEMD_SHUTDOWN_COMM: &str = "systemd-shutdow";
const HOST_SHUTDOWN_POLL: Duration = Duration::from_secs(2);

impl ShimExecutor {
    pub async fn run(&mut self) -> Result<()> {
        crate::panic_hook::set_panic_hook();
        let sid = self.args.id.clone();
        let bundle_path = get_bundle_path().context("get bundle")?;
        let path = bundle_path.join("log");
        let _logger_guard =
            logger::set_logger(path.to_str().unwrap(), &sid, self.args.debug).context("set logger");
        // Regist shim logger for later use.
        logging::register_subsystem_logger("runtimes", "shim");

        self.do_run()
            .await
            .map_err(|err| {
                error!(sl!(), "failed run shim {:?}", err);
                err
            })
            .context("run shim")?;

        Ok(())
    }

    async fn do_run(&mut self) -> Result<()> {
        info!(sl!(), "start to run");
        exit_on_host_shutdown().context("watch for the host shutdown")?;
        self.args.validate(false).context("validate")?;

        let address = self.socket_address(&self.args.id)?;
        let socket_path = socket_path(&address)?;
        let socket_id = file_id(&socket_path);

        let result = self.serve().await;
        remove_socket_if_unchanged(&socket_path, socket_id);
        result
    }

    async fn serve(&mut self) -> Result<()> {
        let server_fd = get_server_fd().context("get server fd")?;
        let service_manager = service::ServiceManager::new(
            &self.args.id,
            &self.args.publish_binary,
            &self.args.address,
            &self.args.namespace,
            server_fd,
        )
        .await
        .context("new shim server")?;
        service_manager.run().await.context("run")?;

        Ok(())
    }
}

// The shim ignores SIGTERM and leaves on the Shutdown of its container manager.
// When the host goes down with a sandbox left, the manager is stopped first and
// that request never comes, so systemd-shutdown waits its full timeout, 90s by
// default, for the shim. By then PID 1 is systemd-shutdown itself: every service
// is stopped, and nobody is left to ask for an exit status.
//
// SIGTERM alone does not tell this from the stop of a unit, where the shim still
// has a sandbox to clean up. Nor is it handled here: the VMM and virtiofsd inherit
// that it is ignored, and must not lose this. A thread of its own keeps this
// working when the runtime is stuck on what is already gone.
fn exit_on_host_shutdown() -> Result<()> {
    thread::Builder::new()
        .name("host-shutdown".to_owned())
        .spawn(|| {
            while !host_is_shutting_down(Path::new(INIT_COMM)) {
                thread::sleep(HOST_SHUTDOWN_POLL);
            }
            // SAFETY: _exit has no preconditions. Exit handlers are left out as
            // they could wait for threads that are stuck.
            unsafe { libc::_exit(0) }
        })?;
    Ok(())
}

fn host_is_shutting_down(init_comm: &Path) -> bool {
    fs::read_to_string(init_comm).is_ok_and(|comm| comm.trim_end() == SYSTEMD_SHUTDOWN_COMM)
}

fn file_id(path: &Path) -> Option<(u64, u64)> {
    fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

// Once this shim stops listening, a new `shim start` of the same sandbox may
// already have replaced the socket file, which must then be left alone.
fn remove_socket_if_unchanged(path: &Path, id: Option<(u64, u64)>) {
    if id.is_some() && file_id(path) == id {
        if let Err(e) = fs::remove_file(path) {
            warn!(sl!(), "failed to remove socket {:?}: {}", path, e);
        }
    }
}

fn get_server_fd() -> Result<RawFd> {
    let env_fd = std::env::var(ENV_KATA_RUNTIME_BIND_FD).map_err(Error::EnvVar)?;
    let fd = env_fd
        .parse::<RawFd>()
        .map_err(|_| Error::ServerFd(env_fd))?;
    set_cloexec(fd).context("set close-on-exec on the server fd")?;
    Ok(fd)
}

// `shim start` hands the listener down without close-on-exec, and the VMM and
// virtiofsd would inherit it too. Once the shim is gone, they keep its socket
// accepting connections nobody serves, and a container manager connecting to
// it waits forever instead of finding the shim dead.
fn set_cloexec(fd: RawFd) -> Result<()> {
    // SAFETY: the fd stays open for the whole shim lifetime.
    let fd = unsafe { BorrowedFd::borrow_raw(fd) };
    fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::{io::AsRawFd, net::UnixListener};

    use serial_test::serial;

    use super::*;

    #[test]
    fn test_host_is_shutting_down() {
        let dir = tempfile::tempdir().unwrap();
        let comm = dir.path().join("comm");
        assert!(!host_is_shutting_down(&comm));

        for (name, expected) in [
            ("systemd\n", false),
            ("init\n", false),
            ("systemd-shutdow\n", true),
        ] {
            fs::write(&comm, name).unwrap();
            assert_eq!(host_is_shutting_down(&comm), expected, "{name:?}");
        }
    }

    #[test]
    fn test_remove_own_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("own.sock");
        let _listener = UnixListener::bind(&path).unwrap();
        let id = file_id(&path);

        remove_socket_if_unchanged(&path, id);
        assert!(!path.exists());
    }

    #[test]
    fn test_keep_replaced_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replaced.sock");
        let _old = UnixListener::bind(&path).unwrap();
        let id = file_id(&path);

        fs::remove_file(&path).unwrap();
        let _new = UnixListener::bind(&path).unwrap();

        remove_socket_if_unchanged(&path, id);
        assert!(path.exists());
    }

    #[test]
    #[serial]
    fn test_server_fd_is_not_inherited() {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("server.sock")).unwrap();
        let fd = listener.as_raw_fd();
        // SAFETY: the listener owns fd for the whole test.
        let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
        fcntl(borrowed, FcntlArg::F_SETFD(FdFlag::empty())).unwrap();

        let saved = std::env::var_os(ENV_KATA_RUNTIME_BIND_FD);
        std::env::set_var(ENV_KATA_RUNTIME_BIND_FD, fd.to_string());
        let result = get_server_fd();
        match saved {
            Some(value) => std::env::set_var(ENV_KATA_RUNTIME_BIND_FD, value),
            None => std::env::remove_var(ENV_KATA_RUNTIME_BIND_FD),
        }

        assert_eq!(result.unwrap(), fd);
        let flags = FdFlag::from_bits_truncate(fcntl(borrowed, FcntlArg::F_GETFD).unwrap());
        assert!(flags.contains(FdFlag::FD_CLOEXEC));
    }
}
