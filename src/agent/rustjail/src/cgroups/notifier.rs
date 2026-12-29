// Copyright (c) 2020 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsFd, AsRawFd, FromRawFd};
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use futures::StreamExt as _;
use inotify::{Inotify, WatchMask};
use nix::sys::eventfd::{EfdFlags, EventFd};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc::{channel, Receiver};

use crate::cgroups_rs as cgroups;
use crate::pipestream::PipeStream;

const CGROUP2_ROOT: &str = "/sys/fs/cgroup";

// Convenience function to obtain the scope logger.
fn sl() -> slog::Logger {
    slog_scope::logger().new(o!("subsystem" => "cgroups_notifier"))
}

pub async fn notify_oom(cid: &str, cg_dir: String) -> Result<Receiver<String>> {
    if cgroups::hierarchies::is_cgroup2_unified_mode() {
        return notify_on_oom_v2(cid, cg_dir).await;
    }
    notify_on_oom(cid, cg_dir).await
}

// get_value_from_cgroup parse cgroup file with `Flat keyed`
// and get the value of `key`.
// Flat keyed file format:
//   KEY0 VAL0\n
//   KEY1 VAL1\n
fn get_value_from_cgroup(path: &Path, key: &str) -> Result<i64> {
    let content = fs::read_to_string(path)?;
    debug!(
        sl(),
        "get_value_from_cgroup file: {:?}, content: {}", &path, &content
    );

    for line in content.lines() {
        let arr: Vec<&str> = line.split(' ').collect();
        if arr.len() == 2 && arr[0] == key {
            let r = arr[1].parse::<i64>()?;
            return Ok(r);
        }
    }
    Ok(0)
}

/// Whether a process of the memory cgroup at `cg_dir` was OOM killed.
pub fn oom_killed(cg_dir: &str) -> bool {
    if !cgroups::hierarchies::is_cgroup2_unified_mode() {
        return oom_kills(&Path::new(cg_dir).join("memory.oom_control"));
    }

    let events = Path::new(cg_dir).join("memory.events");
    if oom_kills(&events) {
        return true;
    }
    if events.exists() {
        return false;
    }

    // systemd removes the cgroup of a scope as soon as its last process is
    // gone, mostly before that process is waited for, and the count with it.
    // The kernel's log still has the kill: it is written before the signal.
    let Some(cgroup) = cg_dir.strip_prefix(CGROUP2_ROOT) else {
        return false;
    };
    match kernel_log() {
        Ok(log) => log_has_oom_kill(&log, cgroup),
        Err(err) => {
            warn!(sl(), "failed to read the kernel's log: {:?}", err);
            false
        }
    }
}

/// The records of the kernel's log, as /dev/kmsg gives them.
fn kernel_log() -> io::Result<Vec<String>> {
    let mut kmsg = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/kmsg")?;
    let mut records = Vec::new();
    // A read gives one record, and fails if it does not fit.
    let mut buf = [0u8; 8192];
    loop {
        match kmsg.read(&mut buf) {
            Ok(0) => return Ok(records),
            Ok(len) => records.push(String::from_utf8_lossy(&buf[..len]).into_owned()),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(records),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            // The next record was overwritten; the read after this one goes on
            // with the oldest there is.
            Err(err) if err.raw_os_error() == Some(libc::EPIPE) => {}
            Err(err) => return Err(err),
        }
    }
}

/// Whether the kernel's log tells of an OOM kill in `cgroup` or below it.
fn log_has_oom_kill(records: &[String], cgroup: &str) -> bool {
    // As /dev/kmsg escapes it.
    let task = format!(",task_memcg={}", cgroup.replace('\\', "\\x5c"));
    records.iter().any(|record| {
        // "<priority>,<sequence>,<time>,<flags>;<message>". What userspace
        // writes to /dev/kmsg never has the kernel's facility, 0.
        let Some((prefix, message)) = record.split_once(';') else {
            return false;
        };
        let of_kernel = prefix
            .split(',')
            .next()
            .and_then(|priority| priority.parse::<u32>().ok())
            .is_some_and(|priority| priority < 8);
        of_kernel
            && message.starts_with("oom-kill:")
            && message
                .split_once(&task)
                .is_some_and(|(_, rest)| rest.starts_with([',', '/']))
    })
}

fn oom_kills(path: &Path) -> bool {
    get_value_from_cgroup(path, "oom_kill").unwrap_or(0) > 0
}

// notify_on_oom returns channel on which you can expect event about OOM,
// if process died without OOM this channel will be closed.
pub async fn notify_on_oom_v2(containere_id: &str, cg_dir: String) -> Result<Receiver<String>> {
    register_memory_event_v2(containere_id, cg_dir, "memory.events", "cgroup.events").await
}

async fn register_memory_event_v2(
    containere_id: &str,
    cg_dir: String,
    memory_event_name: &str,
    cgroup_event_name: &str,
) -> Result<Receiver<String>> {
    let event_control_path = Path::new(&cg_dir).join(memory_event_name);
    let cgroup_event_control_path = Path::new(&cg_dir).join(cgroup_event_name);
    info!(
        sl(),
        "register_memory_event_v2 event_control_path: {:?}", &event_control_path
    );
    info!(
        sl(),
        "register_memory_event_v2 cgroup_event_control_path: {:?}", &cgroup_event_control_path
    );

    let mut inotify = Inotify::init().context("Failed to initialize inotify")?;

    // watching oom kill
    let ev_wd = inotify
        .add_watch(&event_control_path, WatchMask::MODIFY)
        .context(format!("failed to add watch for {:?}", event_control_path))?;

    // Because no `unix.IN_DELETE|unix.IN_DELETE_SELF` event for cgroup file system, so watching all process exited
    let cg_wd = inotify
        .add_watch(&cgroup_event_control_path, WatchMask::MODIFY)
        .context(format!(
            "failed to add watch for {:?}",
            cgroup_event_control_path
        ))?;

    info!(sl(), "ev_wd: {:?}", ev_wd);
    info!(sl(), "cg_wd: {:?}", cg_wd);

    let (sender, receiver) = channel(100);
    let containere_id = containere_id.to_string();

    tokio::spawn(async move {
        let mut buffer = [0; 32];
        let mut stream = inotify
            .event_stream(&mut buffer)
            .expect("create inotify event stream failed");

        while let Some(event_or_error) = stream.next().await {
            let event = event_or_error.unwrap();
            debug!(
                sl(),
                "container[{}] get event for container: {:?}", &containere_id, &event
            );
            // info!("is1: {}", event.wd == wd1);
            debug!(sl(), "event.wd: {:?}", event.wd);

            if event.wd == ev_wd {
                let oom = get_value_from_cgroup(&event_control_path, "oom_kill");
                if oom.unwrap_or(0) > 0 {
                    let _ = sender.send(containere_id.clone()).await.map_err(|e| {
                        error!(sl(), "send containere_id failed, error: {:?}", e);
                    });
                    return;
                }
            } else if event.wd == cg_wd {
                let pids = get_value_from_cgroup(&cgroup_event_control_path, "populated");
                if pids.unwrap_or(-1) == 0 {
                    return;
                }
            }

            // When a cgroup is destroyed, an event is sent to eventfd.
            // So if the control path is gone, return instead of notifying.
            if !Path::new(&event_control_path).exists() {
                return;
            }
        }
    });

    Ok(receiver)
}

// notify_on_oom returns channel on which you can expect event about OOM,
// if process died without OOM this channel will be closed.
async fn notify_on_oom(cid: &str, dir: String) -> Result<Receiver<String>> {
    if dir.is_empty() {
        return Err(anyhow!("memory controller missing"));
    }

    register_memory_event(cid, dir, "memory.oom_control", "").await
}

async fn register_memory_event(
    cid: &str,
    cg_dir: String,
    event_name: &str,
    arg: &str,
) -> Result<Receiver<String>> {
    let path = Path::new(&cg_dir).join(event_name);
    let event_file = File::open(path.clone())?;

    let eventfd = EventFd::from_value_and_flags(0, EfdFlags::EFD_CLOEXEC)?;

    let event_control_path = Path::new(&cg_dir).join("cgroup.event_control");

    // Get raw fd and prevent eventfd from closing it when it drops
    let eventfd_raw = eventfd.as_fd().as_raw_fd();
    let data = if arg.is_empty() {
        format!("{} {}", eventfd_raw, event_file.as_raw_fd())
    } else {
        format!("{} {} {}", eventfd_raw, event_file.as_raw_fd(), arg)
    };

    fs::write(&event_control_path, data)?;

    // Transfer ownership to PipeStream and prevent eventfd from closing the fd
    let mut eventfd_stream = unsafe { PipeStream::from_raw_fd(eventfd_raw) };
    std::mem::forget(eventfd);

    let (sender, receiver) = tokio::sync::mpsc::channel(100);
    let containere_id = cid.to_string();

    tokio::spawn(async move {
        loop {
            let mut buf = [0u8; 8];
            match eventfd_stream.read(&mut buf).await {
                Err(err) => {
                    warn!(sl(), "failed to read from eventfd: {:?}", err);
                    return;
                }
                Ok(_) => {
                    if let Ok(times) = get_value_from_cgroup(&path, "oom_kill") {
                        if times < 1 {
                            // Do not send an OOM event in the case where no OOM has occurred
                            continue;
                        }
                    }
                    // Send an OOM event in two cases:
                    // 1. The value is not empty && times > 0: OOM kill has occurred.
                    // 2. The value is empty: Do what previous implemention did.
                }
            }

            // When a cgroup is destroyed, an event is sent to eventfd.
            // So if the control path is gone, return instead of notifying.
            if !Path::new(&event_control_path).exists() {
                return;
            }

            let _ = sender.send(containere_id.clone()).await.map_err(|e| {
                error!(sl(), "send containere_id failed, error: {:?}", e);
            });
        }
    });

    Ok(receiver)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oom_kills_are_those_of_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("memory.events");
        assert!(!oom_kills(&path));
        fs::write(&path, "low 0\nhigh 0\nmax 9\noom 1\noom_kill 0\n").unwrap();
        assert!(!oom_kills(&path));
        fs::write(&path, "low 0\nhigh 0\nmax 9\noom 1\noom_kill 2\n").unwrap();
        assert!(oom_kills(&path));
    }

    #[test]
    fn oom_kills_of_a_removed_cgroup_are_those_of_the_kernels_log() {
        let record = |priority: u32, task: &str| {
            format!(
                "{priority},512,8702131,-;oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),\
                 cpuset=docker-a.scope,mems_allowed=0,oom_memcg=/system.slice/docker-a.scope,\
                 task_memcg={task},task=tail,pid=200,uid=0\n"
            )
        };
        let killed = |record: String, cgroup| log_has_oom_kill(&[record], cgroup);
        let a = "/system.slice/docker-a.scope";

        assert!(killed(record(6, a), a));
        // Of a cgroup the container made in its own.
        assert!(killed(record(6, "/system.slice/docker-a.scope/b"), a));
        // Of another container.
        assert!(!killed(record(6, "/system.slice/docker-b.scope"), a));
        assert!(!killed(record(6, "/system.slice/docker-a.scope2"), a));
        // Not the kernel's words.
        assert!(!killed(record(14, a), a));
        assert!(!killed(format!("6,1,2,-;tail: {}", record(6, a)), a));
        // systemd escapes some characters in the names of its units.
        assert!(killed(
            record(6, r"/system.slice/docker-a\x5cx2db.scope"),
            r"/system.slice/docker-a\x2db.scope"
        ));
        assert!(!log_has_oom_kill(&[], a));
    }
}
