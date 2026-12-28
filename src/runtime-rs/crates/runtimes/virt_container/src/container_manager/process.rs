// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use std::{fs::File, os::unix::fs::OpenOptionsExt, sync::Arc};

use agent::Agent;
use anyhow::{Context, Result};
use awaitgroup::{WaitGroup, Worker as WaitGroupWorker};
use common::types::{
    ContainerProcess, ProcessExitStatus, ProcessStateInfo, ProcessStatus, ProcessType, PID,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{watch, RwLock};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, Span};

use super::container::Container;
use super::io::{BinaryLogger, ContainerIo, PassfdIo, ShimIo};
use super::{is_agent_timeout, logger_with_process};
use crate::UNKNOWN_EXIT_STATUS;

/// How long an exited container may take to write back its volumes. After that
/// the volume is taken for dead, and the sandbox must not stay for ever.
const GUEST_REMOVAL_LIMIT: Duration = Duration::from_secs(600);

pub type ProcessWatcher = (
    Option<watch::Receiver<bool>>,
    Arc<RwLock<ProcessExitStatus>>,
);

#[derive(Debug, PartialEq)]
enum StdIoType {
    Stdin,
    Stdout,
    Stderr,
}

#[derive(Debug)]
pub struct Process {
    pub process: ContainerProcess,
    pub pid: u32,
    logger: slog::Logger,
    pub bundle: String,

    pub stdin: Option<String>,
    pub stdout: Option<String>,
    pub stderr: Option<String>,

    // In linux, when a FIFO is opened and there are no writers, the reader
    // will continuously receive the HUP event. This can be problematic.
    // To avoid this problem, we open stdin in write mode and keep the stdin-writer
    pub stdin_w: Option<File>,
    // We need to open the stdout as the read mode and keep the open endpoint
    // until the process is delete. otherwise,
    // the process would exit before the containerd side open and read
    // the stdout fifo, thus Kata would write all of the stdout contents into
    // the stdout fifo and then closed the write endpoint. Then, containerd
    // open the stdout fifo and try to read, since the write side had closed,
    // thus containerd would block on the read forever.
    // Here we keep the stdout/stderr read endpoint File in the process struct,
    // which would be destroied when containerd send the delete rpc call,
    // at this time the containerd had waited the stdout read return, thus it
    // can make sure the contents in the stdout/stderr fifo wouldn't be lost.
    pub stdout_r: Option<File>,
    // The purpose is the same as stdout_r
    pub stderr_r: Option<File>,

    pub terminal: bool,

    pub height: u32,
    pub width: u32,
    pub status: Arc<RwLock<ProcessStatus>>,
    // Set once the guest has reported the process's end, which for a
    // container comes before the guest lets go of it (release_guest) and so
    // before `status` says Stopped.
    exited: Arc<AtomicBool>,

    pub exit_status: Arc<RwLock<ProcessExitStatus>>,
    pub exit_watcher_rx: Option<watch::Receiver<bool>>,
    pub exit_watcher_tx: Option<watch::Sender<bool>>,

    // io streams using vsock fd passthrough feature
    pub passfd_io: Option<PassfdIo>,
}

fn open_fifo(path: &str, is_read: bool, is_write: bool) -> Result<File> {
    let file = std::fs::OpenOptions::new()
        .read(is_read)
        .write(is_write)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;

    Ok(file)
}

fn open_fifo_read(path: &str) -> Result<File> {
    open_fifo(path, true, false)
}

fn open_fifo_write(path: &str) -> Result<File> {
    open_fifo(path, false, true)
}

fn is_binary_stdio(value: &str) -> bool {
    url::Url::parse(value)
        .map(|uri| uri.scheme() == "binary")
        .unwrap_or(false)
}

/// Reads the state of a process without what locks the process: a request to
/// the agent can hold that for as long as the agent does not answer.
#[derive(Clone)]
pub struct StateReader {
    /// What never changes of it.
    info: ProcessStateInfo,
    status: Arc<RwLock<ProcessStatus>>,
    exit_status: Arc<RwLock<ProcessExitStatus>>,
    exited: Arc<AtomicBool>,
}

impl StateReader {
    /// See Process::has_exited.
    pub fn has_exited(&self) -> bool {
        self.exited.load(Ordering::SeqCst)
    }

    pub async fn state(&self) -> ProcessStateInfo {
        let exit_status = self.exit_status.read().await;
        ProcessStateInfo {
            status: *self.status.read().await,
            exit_status: exit_status.exit_code,
            exited_at: exit_status.exit_time,
            ..self.info.clone()
        }
    }
}

impl Process {
    pub fn new(
        process: &ContainerProcess,
        pid: u32,
        bundle: &str,
        stdin: Option<String>,
        stdout: Option<String>,
        stderr: Option<String>,
        terminal: bool,
    ) -> Process {
        let (sender, receiver) = watch::channel(false);

        Process {
            process: process.clone(),
            pid,
            logger: logger_with_process(process),
            bundle: bundle.to_string(),
            stdin,
            stdout,
            stderr,
            stdin_w: None,
            stdout_r: None,
            stderr_r: None,
            terminal,
            height: 0,
            width: 0,
            status: Arc::new(RwLock::new(ProcessStatus::Created)),
            exited: Arc::new(AtomicBool::new(false)),
            exit_status: Arc::new(RwLock::new(ProcessExitStatus::new())),
            exit_watcher_rx: Some(receiver),
            exit_watcher_tx: Some(sender),
            passfd_io: None,
        }
    }

    /// Whether the guest has reported this process's end, even if its
    /// container is still being released.
    pub fn has_exited(&self) -> bool {
        self.exited.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn set_exited(&self) {
        self.exited.store(true, Ordering::SeqCst);
    }

    pub fn pre_fifos_open(&mut self) -> Result<()> {
        if let Some(ref stdout) = self.stdout {
            if !is_binary_stdio(stdout) {
                self.stdout_r = Some(open_fifo_read(stdout).context("open stdout")?);
            }
        }

        if !self.terminal {
            if let Some(ref stderr) = self.stderr {
                if !is_binary_stdio(stderr) {
                    self.stderr_r = Some(open_fifo_read(stderr).context("open stderr")?);
                }
            }
        }

        Ok(())
    }

    pub fn post_fifos_open(&mut self) -> Result<()> {
        if let Some(ref stdin) = self.stdin {
            self.stdin_w = Some(open_fifo_write(stdin)?);
        }
        Ok(())
    }

    /// Init the `passfd_io` struct and vsock connections for io to the agent.
    pub async fn passfd_io_init(&mut self, hvsock_uds_path: &str, passfd_port: u32) -> Result<()> {
        info!(self.logger, "passfd io init");

        // Binary loggers need the host shim to feed their pipes, so this
        // process uses the legacy agent streams instead of passfd.
        if self.stdout.as_deref().is_some_and(is_binary_stdio)
            || self.stderr.as_deref().is_some_and(is_binary_stdio)
        {
            info!(self.logger, "binary logger disables passfd io");
            return Ok(());
        }

        let mut passfd_io =
            PassfdIo::new(self.stdin.clone(), self.stdout.clone(), self.stderr.clone()).await;

        self.pre_fifos_open()?;
        passfd_io
            .open_and_passfd(hvsock_uds_path, passfd_port, self.terminal)
            .await
            .context("passfd connect")?;
        self.post_fifos_open()?;

        self.passfd_io = Some(passfd_io);

        Ok(())
    }

    /// (After process started) Send a WaitProcessRequest to agent in the
    /// seperate thread.
    /// This function is only used in passfd io mode.
    pub async fn passfd_io_wait(
        &mut self,
        containers: Arc<RwLock<HashMap<String, Container>>>,
        agent: Arc<dyn Agent>,
    ) -> Result<()> {
        let logger = self.logger.clone();
        info!(logger, "start passfd io wait");
        let wait_span =
            common::detached_wait_span!("process.wait", &Span::current(), &self.process);
        let process = self.process.clone();
        let exit_status = self.exit_status.clone();
        let exit_notifier = self.exit_watcher_tx.take();
        let status = self.status.clone();
        let exited = self.exited.clone();

        let wait_task = async move {
            let req = agent::WaitProcessRequest {
                process_id: process.clone().into(),
            };

            info!(logger, "begin passfd io wait process");
            // An unknown exit must still trigger cleanup without reporting success.
            let (exit_code, oom_killed) = match agent.wait_process(req).await {
                Ok(ret) => {
                    info!(
                        logger,
                        "end passfd io wait process exit code {}", ret.status
                    );
                    (ret.status, ret.oom_killed)
                }
                Err(e) => {
                    error!(logger, "failed to passfd io wait process {:?}", e);
                    (UNKNOWN_EXIT_STATUS, false)
                }
            };

            exited.store(true, Ordering::SeqCst);
            release_guest(&containers, &agent, &process, &logger).await;

            let containers = containers.read().await;
            let container_id = &process.container_id.container_id;
            if let Some(c) = containers.get(container_id) {
                if let Err(err) = c.stop_process(&process).await {
                    error!(
                        logger,
                        "Failed to stop process, process = {:?}, err = {:?}", process, err
                    );
                }
            } else {
                error!(
                    logger,
                    "Failed to stop process, since container {} not found", container_id
                );
            }

            let mut exit_status = exit_status.write().await;
            exit_status.update_exit_code(exit_code);
            exit_status.oom_killed = oom_killed;
            drop(exit_status);

            let mut status = status.write().await;
            *status = ProcessStatus::Stopped;
            drop(status);

            drop(exit_notifier);
            info!(logger, "end passfd io wait thread");
        };
        tokio::spawn(wait_task.instrument(wait_span));
        Ok(())
    }

    pub async fn start_io_and_wait(
        &mut self,
        containers: Arc<RwLock<HashMap<String, Container>>>,
        agent: Arc<dyn Agent>,
        container_io: ContainerIo,
    ) -> Result<()> {
        info!(self.logger, "start io and wait");

        self.pre_fifos_open()?;
        // new shim io
        let shim_io = ShimIo::new(
            &self.stdin,
            &self.stdout,
            &self.stderr,
            self.process.container_id(),
            &std::env::var("NAMESPACE").unwrap_or_default(),
        )
        .await
        .context("new shim io")?;
        self.post_fifos_open()?;

        // start io copy for stdin
        if let Some(stdin) = shim_io.stdin {
            self.run_io_copy(StdIoType::Stdin, None, stdin, container_io.stdin)
                .await?;
        }

        // prepare for wait group for stdout, stderr
        let wg = WaitGroup::new();
        let wgw = wg.worker();

        // start io copy for stdout
        if let Some(stdout) = shim_io.stdout {
            self.run_io_copy(
                StdIoType::Stdout,
                Some(wgw.clone()),
                container_io.stdout,
                stdout,
            )
            .await?;
        }

        // start io copy for stderr
        if !self.terminal {
            if let Some(stderr) = shim_io.stderr {
                self.run_io_copy(StdIoType::Stderr, Some(wgw), container_io.stderr, stderr)
                    .await?;
            }
        }

        self.run_io_wait(containers, agent, wg, shim_io.binary_logger)
            .await
            .context("run io thread")?;
        Ok(())
    }

    async fn run_io_copy(
        &self,
        io_type: StdIoType,
        wgw: Option<WaitGroupWorker>,
        mut reader: Box<dyn AsyncRead + Send + Unpin>,
        mut writer: Box<dyn AsyncWrite + Send + Unpin>,
    ) -> Result<()> {
        let io_name = format!("{io_type:?}");

        info!(self.logger, "run_io_copy[{}] starts", io_name);
        let logger = self.logger.new(o!("io_name" => io_name.clone()));

        tokio::spawn(async move {
            match tokio::io::copy(&mut reader, &mut writer).await {
                Err(e) => {
                    warn!(
                        logger,
                        "run_io_copy[{}]: failed to copy stream: {}", io_name, e
                    );
                }
                Ok(length) => {
                    info!(
                        logger,
                        "run_io_copy[{}]: stop to copy stream length {}", io_name, length
                    );
                    // Send EOF to agent by calling rpc write_stdin with 0 length data
                    if io_type == StdIoType::Stdin {
                        writer
                            .shutdown()
                            .await
                            .map_err(|e| {
                                error!(
                                    logger,
                                    "run_io_copy[{}]: failed to shutdown: {:?}", io_name, e
                                );
                                e
                            })
                            .ok();
                    }
                }
            };

            // Close the destination before notifying the waiter. Binary
            // loggers must see pipe EOF before their shutdown signal.
            drop(writer);
            if let Some(w) = wgw {
                w.done()
            }
        });

        Ok(())
    }

    /// A container is considered exited once its IO ended.
    /// This function waits for IO to end. And then, do some cleanup
    /// things.
    async fn run_io_wait(
        &mut self,
        containers: Arc<RwLock<HashMap<String, Container>>>,
        agent: Arc<dyn Agent>,
        mut wg: WaitGroup,
        binary_logger: Option<BinaryLogger>,
    ) -> Result<()> {
        let logger = self.logger.clone();
        info!(logger, "start run io wait");
        let wait_span =
            common::detached_wait_span!("process.wait", &Span::current(), &self.process);
        let process = self.process.clone();
        let exit_status = self.exit_status.clone();
        let exit_notifier = self.exit_watcher_tx.take();
        let status = self.status.clone();
        let exited = self.exited.clone();

        let wait_task = async move {
            // wait on all of the container's io stream terminated
            info!(logger, "begin wait group io");
            wg.wait().await;
            info!(logger, "end wait group for io");

            if let Some(binary_logger) = binary_logger {
                binary_logger.shutdown().await;
            }

            let req = agent::WaitProcessRequest {
                process_id: process.clone().into(),
            };

            info!(logger, "begin wait process");
            // If wait_process fails (e.g., VM died), we still set status to Stopped
            // This ensures that subsequent Kill() calls see the process as already stopped and return success.
            let (exit_code, oom_killed) = match agent.wait_process(req).await {
                Ok(ret) => {
                    info!(logger, "end wait process exit code {}", ret.status);
                    (ret.status, ret.oom_killed)
                }
                Err(e) => {
                    // Don't return early - continue to set status to Stopped.
                    // Use UNKNOWN_EXIT_STATUS (255) to match containerd's convention.
                    error!(logger, "failed to wait process {:?}", e);
                    (UNKNOWN_EXIT_STATUS, false)
                }
            };

            exited.store(true, Ordering::SeqCst);
            release_guest(&containers, &agent, &process, &logger).await;

            let containers = containers.read().await;
            let container_id = &process.container_id.container_id;
            if let Some(c) = containers.get(container_id) {
                if let Err(err) = c.stop_process(&process).await {
                    error!(
                        logger,
                        "Failed to stop process, process = {:?}, err = {:?}", process, err
                    );
                }
            } else {
                error!(
                    logger,
                    "Failed to stop process, since container {} not found", container_id
                );
            }

            let mut exit_status = exit_status.write().await;
            exit_status.update_exit_code(exit_code);
            exit_status.oom_killed = oom_killed;
            drop(exit_status);

            let mut status = status.write().await;
            *status = ProcessStatus::Stopped;
            drop(status);

            drop(exit_notifier);
            info!(logger, "end io wait thread");
        };
        tokio::spawn(wait_task.instrument(wait_span));
        Ok(())
    }

    pub fn fetch_exit_watcher(&self) -> Result<ProcessWatcher> {
        Ok((self.exit_watcher_rx.clone(), self.exit_status.clone()))
    }

    pub fn state_reader(&self) -> StateReader {
        StateReader {
            info: ProcessStateInfo {
                container_id: self.process.container_id.container_id.clone(),
                exec_id: self.process.exec_id.clone(),
                pid: PID { pid: self.pid },
                bundle: self.bundle.clone(),
                stdin: self.stdin.clone(),
                stdout: self.stdout.clone(),
                stderr: self.stderr.clone(),
                terminal: self.terminal,
                status: ProcessStatus::Unknown,
                exit_status: 0,
                exited_at: None,
            },
            status: self.status.clone(),
            exit_status: self.exit_status.clone(),
            exited: self.exited.clone(),
        }
    }

    pub async fn state(&self) -> Result<ProcessStateInfo> {
        Ok(self.state_reader().state().await)
    }

    pub async fn stop(&mut self) {
        let mut status = self.status.write().await;
        *status = ProcessStatus::Stopped;
    }

    /// Close the stdin of the process in container.
    pub async fn close_io(&mut self, _agent: Arc<dyn Agent>) {
        // Close the stdin writer keeper so that
        // the end signal could be received in the read side
        self.stdin_w.take();

        // The stdin will be closed when EOF is got in rpc `read_stdout` of agent
        // so we will not call agent.close_stdin anymore.
    }

    pub async fn get_status(&self) -> ProcessStatus {
        let status = self.status.read().await;
        *status
    }

    pub async fn set_status(&self, new_status: ProcessStatus) {
        let mut status = self.status.write().await;
        *status = new_status;
    }
}

/// Have the guest remove a container that has exited, which unmounts its
/// volumes. This is before anything is locked for the clean-up, as it can take
/// long: what was written is written back, at the pace of the volume. The exit
/// is not told before, because the VM may be stopped then.
async fn release_guest(
    containers: &RwLock<HashMap<String, Container>>,
    agent: &Arc<dyn Agent>,
    process: &ContainerProcess,
    logger: &slog::Logger,
) {
    if process.process_type != ProcessType::Container {
        return;
    }
    let cid = &process.container_id.container_id;
    let overdue = match containers.read().await.get(cid) {
        Some(c) => {
            c.copy_termination_log().await;
            c.guest_overdue.clone()
        }
        None => return,
    };
    if remove_from_guest(agent.as_ref(), cid, logger, GUEST_REMOVAL_LIMIT, &overdue).await {
        if let Some(c) = containers.read().await.get(cid) {
            c.set_removed_from_agent().await;
        }
    }
}

/// Ask until the guest has removed the container; each request has a deadline
/// of its own. An agent that does not answer at all is for the health check.
/// When the limit is over `overdue` has the VM stopped.
pub(super) async fn remove_from_guest(
    agent: &dyn Agent,
    cid: &str,
    logger: &slog::Logger,
    limit: Duration,
    overdue: &CancellationToken,
) -> bool {
    let start = Instant::now();
    loop {
        let req = agent::RemoveContainerRequest {
            container_id: cid.to_string(),
        };
        match agent.remove_container(req).await {
            Ok(_) => return true,
            Err(err) if !is_agent_timeout(&err) => {
                warn!(logger, "agent remove container failed: {err}");
                return false;
            }
            Err(_) if start.elapsed() >= limit => {
                error!(
                    logger,
                    "the guest did not release the container within {limit:?}, data may be lost"
                );
                overdue.cancel();
                return false;
            }
            Err(_) => warn!(
                logger,
                "the guest is still releasing the container after {:?}",
                start.elapsed()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_binary_stdio;

    #[test]
    fn identifies_binary_logger_uri() {
        assert!(is_binary_stdio(
            "binary:///usr/bin/logger?config=%2Frun%2Flog.json"
        ));
        assert!(!is_binary_stdio("/run/containerd/io/stdout"));
        assert!(!is_binary_stdio("file:///run/container.log"));
    }

    #[tokio::test]
    async fn the_state_is_read_while_the_process_is_locked() {
        use super::*;

        let process = ContainerProcess::new("container", "").unwrap();
        let process = Process::new(&process, 7, "/b", None, None, None, true);
        let reader = process.state_reader();
        let process = RwLock::new(process);

        // As an exec or a kill does while the agent has not answered.
        let locked = process.write().await;
        assert_eq!(reader.state().await.status, ProcessStatus::Created);
        locked.set_status(ProcessStatus::Running).await;
        let state = reader.state().await;
        assert_eq!(state.status, ProcessStatus::Running);
        assert_eq!((state.pid.pid, state.bundle.as_str()), (7, "/b"));
        assert!(state.terminal && state.exited_at.is_none());

        locked.exit_status.write().await.update_exit_code(3);
        locked.set_status(ProcessStatus::Stopped).await;
        let state = reader.state().await;
        assert_eq!(
            (state.status, state.exit_status),
            (ProcessStatus::Stopped, 3)
        );
        assert!(state.exited_at.is_some());
    }

    #[tokio::test]
    async fn test_passfd_io_wait_agent_error() {
        use super::*;

        let container_process = ContainerProcess::new("container", "").unwrap();
        let mut process = Process::new(&container_process, 0, "", None, None, None, false);
        let (watcher, exit_status) = process.fetch_exit_watcher().unwrap();
        let agent: Arc<dyn Agent> = Arc::new(agent::kata::KataAgent::new(Default::default()));

        process
            .passfd_io_wait(Arc::new(RwLock::new(HashMap::new())), agent)
            .await
            .unwrap();
        let mut watcher = watcher.unwrap();
        tokio::time::timeout(Duration::from_secs(30), watcher.changed())
            .await
            .expect("the exit is reported")
            .unwrap_err();

        assert_eq!(exit_status.read().await.exit_code, UNKNOWN_EXIT_STATUS);
        assert_eq!(process.get_status().await, ProcessStatus::Stopped);
    }
}
