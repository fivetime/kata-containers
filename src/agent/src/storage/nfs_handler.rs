// Copyright (c) 2026 fivetime
//
// SPDX-License-Identifier: Apache-2.0
//

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use kata_sys_util::mount::parse_mount_options;
use kata_types::device::DRIVER_NFS_TYPE;
use kata_types::mount::StorageDevice;
use nix::mount::{umount2, MntFlags, MsFlags};
use nix::unistd::Gid;
use protocols::agent::Storage;
use slog::Logger;
use tokio::time::{timeout, timeout_at};
use tracing::instrument;

use crate::mount::baremount;
use crate::storage::{new_device, StorageContext, StorageHandler, MODE_SETGID};
use crate::storage_network::{run_in_netns, StorageNetwork};

/// What the server tells the clients of its exports apart by. The kernel's
/// own choice is the host name, and pods may share theirs.
const CLIENT_ID_PATH: &str = "/sys/module/nfs/parameters/nfs4_unique_id";

/// The kernel takes 63 characters, one less than a sandbox id has.
const CLIENT_ID_LEN: usize = 63;

/// An unreachable server holds a mount for minutes. The runtime waits 30
/// seconds for the sandbox, and is to get the reason within them, however many
/// exports there are.
const MOUNT_TIMEOUT: Duration = Duration::from_secs(25);

/// A server may say it has granted an address access before it acts on it.
const REFUSED_FOR: Duration = Duration::from_secs(20);
const MOUNT_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// Unmounting writes out what the pod left in the page cache. A server that
/// is gone cannot take it, and must not hold up the end of the pod.
const UNMOUNT_TIMEOUT: Duration = Duration::from_secs(4);

/// Mounts an NFS export over the storage network of the sandbox.
#[derive(Debug)]
pub struct NfsHandler {}

#[async_trait::async_trait]
impl StorageHandler for NfsHandler {
    #[instrument]
    fn driver_types(&self) -> &[&str] {
        &[DRIVER_NFS_TYPE]
    }

    #[instrument]
    async fn create_device(
        &self,
        storage: Storage,
        ctx: &mut StorageContext,
    ) -> Result<Arc<dyn StorageDevice>> {
        let (netns, deadline, client_id) = {
            let mut sandbox = ctx.sandbox.lock().await;
            let client_id = sandbox.id.clone();
            let network = sandbox
                .storage_network
                .as_mut()
                .ok_or_else(|| anyhow!("no storage network to mount an NFS export over"))?;
            (
                network.netns()?,
                network.mount_deadline(MOUNT_TIMEOUT),
                client_id,
            )
        };

        let mount_point = storage.mount_point.clone();
        let fs_group = storage.fs_group.as_ref().map(|group| group.group_id);
        let logger = ctx.logger.clone();
        let job = run_in_netns(netns, move || {
            mount_export(&logger, &storage, &client_id)?;
            if let Some(gid) = fs_group {
                // The server may well refuse: it need not let root be root.
                // What the export allows is then all the pod gets.
                if let Err(err) = apply_fs_group(Path::new(&storage.mount_point), gid) {
                    warn!(logger, "could not apply fsGroup to an NFS export: {err:#}");
                }
            }
            Ok(())
        });
        timeout_at(deadline, job)
            .await
            .map_err(|_| anyhow!("no answer within {MOUNT_TIMEOUT:?}"))
            .and_then(|result| result)
            .context("could not mount the NFS export")?;

        if let Some(network) = ctx.sandbox.lock().await.storage_network.as_mut() {
            network.mounts.push(mount_point);
        }

        // It outlives the containers; see unmount_exports.
        new_device("".to_string())
    }
}

fn mount_export(logger: &Logger, storage: &Storage, client_id: &str) -> Result<()> {
    if !client_id.is_empty() {
        let client_id: String = client_id.chars().take(CLIENT_ID_LEN).collect();
        fs::write(CLIENT_ID_PATH, client_id).context("name the NFS client")?;
    }
    let mount_point = Path::new(&storage.mount_point);
    fs::create_dir_all(mount_point).context("make the mount point")?;
    let (flags, options) = parse_mount_options(&storage.options)?;
    retry(REFUSED_FOR, MOUNT_RETRY_INTERVAL, || {
        baremount(
            Path::new(&storage.source),
            mount_point,
            &storage.fstype,
            // Others write to it too, and not only from within this guest.
            flags | MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            &options,
            logger,
        )
    })
}

fn retry<F: FnMut() -> Result<()>>(limit: Duration, interval: Duration, mut job: F) -> Result<()> {
    let start = Instant::now();
    loop {
        match job() {
            Err(_) if start.elapsed() + interval < limit => std::thread::sleep(interval),
            result => return result,
        }
    }
}

/// Only the root: the files belong to every pod that has the export.
fn apply_fs_group(path: &Path, gid: u32) -> Result<()> {
    nix::unistd::chown(path, None, Some(Gid::from_raw(gid)))?;
    let meta = fs::metadata(path)?;
    let mut permissions = meta.permissions();
    permissions.set_mode(meta.mode() | MODE_SETGID | 0o070);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

/// Unmount the exports, the containers being gone. That puts what they wrote
/// on the server, and lets the server forget this client and its locks now
/// rather than when its lease runs out.
pub async fn unmount_exports(logger: &Logger, network: &mut StorageNetwork) {
    let mounts = std::mem::take(&mut network.mounts);
    if mounts.is_empty() {
        return;
    }
    let netns = match network.netns() {
        Ok(netns) => netns,
        Err(err) => {
            warn!(logger, "could not unmount NFS exports: {err:#}");
            return;
        }
    };
    let job_logger = logger.clone();
    let job = run_in_netns(netns, move || {
        for mount_point in mounts {
            if let Err(err) = umount2(mount_point.as_str(), MntFlags::empty()) {
                warn!(job_logger, "could not unmount {mount_point}: {err}");
            }
        }
        Ok(())
    });
    match timeout(UNMOUNT_TIMEOUT, job).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => warn!(logger, "could not unmount NFS exports: {err:#}"),
        Err(_) => warn!(logger, "gave up unmounting NFS exports"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::Sandbox;
    use tempfile::tempdir;
    use test_utils::skip_if_not_root;
    use tokio::sync::Mutex;

    #[tokio::test]
    async fn test_refused_without_a_storage_network() {
        skip_if_not_root!();
        let logger = slog::Logger::root(slog::Discard, o!());
        let sandbox = Arc::new(Mutex::new(Sandbox::new(&logger).unwrap()));
        let cid = None;
        let mut ctx = StorageContext {
            cid: &cid,
            is_pod_sandbox: false,
            logger: &logger,
            sandbox: &sandbox,
        };
        let dir = tempdir().unwrap();
        let mount_point = dir.path().join("export");
        let storage = Storage {
            driver: DRIVER_NFS_TYPE.to_string(),
            source: "192.0.2.1:/export".to_string(),
            fstype: "nfs4".to_string(),
            mount_point: mount_point.display().to_string(),
            ..Default::default()
        };
        let err = NfsHandler {}
            .create_device(storage, &mut ctx)
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(err.to_string().contains("no storage network"), "{}", err);
        assert!(!mount_point.exists());
    }

    #[test]
    fn test_retry() {
        let (limit, interval) = (Duration::from_millis(200), Duration::from_millis(20));
        let mut calls = 0;
        let refused_twice = || {
            calls += 1;
            if calls < 3 {
                return Err(anyhow!("EACCES"));
            }
            Ok(())
        };
        retry(limit, interval, refused_twice).unwrap();
        assert_eq!(calls, 3);

        let start = Instant::now();
        assert!(retry(limit, interval, || Err(anyhow!("EACCES"))).is_err());
        assert!(start.elapsed() < 2 * limit);
    }

    #[test]
    fn test_fs_group_is_for_the_root_only() {
        skip_if_not_root!();
        let dir = tempdir().unwrap();
        let file = dir.path().join("theirs");
        fs::write(&file, "x").unwrap();
        apply_fs_group(dir.path(), 4321).unwrap();
        let root = fs::metadata(dir.path()).unwrap();
        assert_eq!(root.gid(), 4321);
        assert_eq!(root.mode() & 0o2070, 0o2070);
        assert_ne!(fs::metadata(&file).unwrap().gid(), 4321);
    }
}
