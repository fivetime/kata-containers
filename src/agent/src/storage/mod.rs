// Copyright (c) 2019 Ant Financial
// Copyright (c) 2023 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use kata_sys_util::mount::{
    create_mount_destination, parse_mount_flags, parse_mount_options, Error as MountError,
};
use kata_types::mount::{
    StorageDevice, StorageHandlerManager, KATA_SHAREDFS_GUEST_PREMOUNT_TAG,
    KATA_VOLUME_OWNERSHIP_PENDING,
};
use nix::mount::MsFlags;
use nix::unistd::{Gid, Uid};
use protocols::agent::Storage;
use protocols::types::FSGroupChangePolicy;
use rustix::fs::CWD;
use rustix::mount::{
    fsconfig_create, fsconfig_set_flag, fsconfig_set_string, fsmount, fsopen, move_mount,
    FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags,
};
use slog::Logger;
use tokio::sync::{Mutex, OwnedMutexGuard};
use tracing::instrument;

use self::bind_watcher_handler::BindWatcherHandler;
use self::block_handler::{PmemHandler, ScsiHandler, VirtioBlkMmioHandler, VirtioBlkPciHandler};
pub use self::ephemeral_handler::update_ephemeral_mounts;
use self::ephemeral_handler::EphemeralHandler;
use self::fs_handler::{OverlayfsHandler, VirtioFsHandler};
pub use self::grow::{grow_filesystem, grow_to_device};
use self::image_pull_handler::ImagePullHandler;
use self::local_handler::LocalHandler;
use self::multi_layer_erofs::{handle_multi_layer_erofs_group, is_multi_layer_storage};
use self::nfs_handler::NfsHandler;
pub use self::nfs_handler::{unmount_exports, update_tls};
use self::sub_path_handler::SubPathHandler;
use crate::mount::{baremount_with_result, is_mounted, remove_mounts, MountResult};
use crate::sandbox::Sandbox;

mod bind_watcher_handler;
mod block_handler;
mod ephemeral_handler;
mod fs_handler;
mod grow;
mod image_pull_handler;
mod local_handler;
pub mod multi_layer_erofs;
mod nfs_handler;
mod sub_path_handler;

const RW_MASK: u32 = 0o660;
const RO_MASK: u32 = 0o440;
const EXEC_MASK: u32 = 0o110;
const MODE_SETGID: u32 = 0o2000;
/// How long a request that is given up waits for its change of ownership to
/// stop. The change looks at the flag before every file.
const OWNERSHIP_STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// What of the time of a request is kept for the rest of it, when a change of
/// ownership is waited for: at most this, and at most a quarter.
const OWNERSHIP_PATIENCE_MARGIN: Duration = Duration::from_secs(5);

lazy_static! {
    static ref STORAGE_MOUNT_LOCKS: std::sync::Mutex<HashMap<PathBuf, Weak<Mutex<()>>>> =
        std::sync::Mutex::new(HashMap::new());
    /// The changes of ownership that are under way or were not asked after
    /// yet, by the mount point of their volume.
    static ref OWNERSHIP_JOBS: std::sync::Mutex<HashMap<String, OwnershipJob>> =
        std::sync::Mutex::new(HashMap::new());
    /// The changes of ownership that were done in this sandbox: the mount
    /// point, the group and whether the volume is read only. A volume is
    /// given to the group of its pod once, as the kubelet does it, and not
    /// again for a container that starts anew.
    static ref OWNERSHIP_DONE: std::sync::Mutex<HashSet<(String, u32, bool)>> =
        std::sync::Mutex::new(HashSet::new());
}

tokio::task_local! {
    /// Until when the request of this task waits for a change of ownership.
    /// Without it, as outside the creation of a container, to its end.
    pub static OWNERSHIP_PATIENCE: Option<Instant>;
}

/// The patience of a request the runtime waits `timeout_nano` for.
pub fn ownership_patience(timeout_nano: i64) -> Option<Instant> {
    if timeout_nano <= 0 {
        return None;
    }
    let timeout = Duration::from_nanos(timeout_nano as u64);
    Some(Instant::now() + timeout - OWNERSHIP_PATIENCE_MARGIN.min(timeout / 4))
}

#[derive(Debug)]
pub struct StorageContext<'a> {
    cid: &'a Option<String>,
    is_pod_sandbox: bool,
    logger: &'a Logger,
    sandbox: &'a Arc<Mutex<Sandbox>>,
}

/// An implementation of generic storage device.
#[derive(Default, Debug)]
pub struct StorageDeviceGeneric {
    path: Option<String>,
}

impl StorageDeviceGeneric {
    /// Create a new instance of `StorageStateCommon`.
    pub fn new(path: String) -> Self {
        StorageDeviceGeneric { path: Some(path) }
    }
}

impl StorageDevice for StorageDeviceGeneric {
    fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    fn cleanup(&self) -> Result<()> {
        let path = match self.path() {
            None => return Ok(()),
            Some(v) => {
                if v.is_empty() {
                    // TODO: Bind watch, local, ephemeral volume has empty path, which will get leaked.
                    return Ok(());
                } else {
                    v
                }
            }
        };
        if !Path::new(path).exists() {
            return Ok(());
        }

        if matches!(is_mounted(path), Ok(true)) {
            let mounts = vec![path.to_string()];
            remove_mounts(&mounts)?;
        }
        if matches!(is_mounted(path), Ok(true)) {
            return Err(anyhow!("failed to umount mountpoint {}", path));
        }

        let p = Path::new(path);
        if p.is_dir() {
            let is_empty = p.read_dir()?.next().is_none();
            if !is_empty {
                return Err(anyhow!("directory is not empty when clean up storage"));
            }
            // "remove_dir" will fail if the mount point is backed by a read-only filesystem.
            // This is the case with the device mapper snapshotter, where we mount the block device
            // directly at the underlying sandbox path which was provided from the base RO kataShared
            // path from the host.
            let _ = fs::remove_dir(p);
        } else if !p.is_file() {
            // TODO: should we remove the file for bind mount?
            return Err(anyhow!(
                "storage path {} is neither directory nor file",
                path
            ));
        }

        Ok(())
    }
}

/// Trait object to handle storage device.
#[async_trait::async_trait]
pub trait StorageHandler: Send + Sync {
    /// Create a new storage device.
    async fn create_device(
        &self,
        storage: Storage,
        ctx: &mut StorageContext,
    ) -> Result<Arc<dyn StorageDevice>>;

    /// Return the driver types that the handler manages.
    fn driver_types(&self) -> &[&str];
}

#[rustfmt::skip]
lazy_static! {
    pub static ref STORAGE_HANDLERS: StorageHandlerManager<Arc<dyn StorageHandler>> = {
        let mut manager: StorageHandlerManager<Arc<dyn StorageHandler>> = StorageHandlerManager::new();
        let handlers: Vec<Arc<dyn StorageHandler>> = vec![
            Arc::new(VirtioBlkMmioHandler {}),
            Arc::new(VirtioBlkPciHandler {}),
            Arc::new(EphemeralHandler {}),
            Arc::new(LocalHandler {}),
            Arc::new(NfsHandler {}),
            Arc::new(SubPathHandler {}),
            Arc::new(PmemHandler {}),
            Arc::new(OverlayfsHandler {}),
            Arc::new(ScsiHandler {}),
            Arc::new(VirtioFsHandler {}),
            Arc::new(BindWatcherHandler {}),
            #[cfg(target_arch = "s390x")]
            Arc::new(self::block_handler::VirtioBlkCcwHandler {}),
            Arc::new(ImagePullHandler {}),
            Arc::new(self::multi_layer_erofs::MultiLayerErofsHandler {}),
        ];

        for handler in handlers {
            manager.add_handler(handler.driver_types(), handler.clone()).unwrap();
        }

        manager
    };
}

/// Result of multi-layer storage handling
struct MultiLayerProcessResult {
    /// The primary device created
    device: Arc<dyn StorageDevice>,
    /// All mount points that were processed as part of this group
    processed_mount_points: Vec<String>,
    /// Temporary mount points (upper/lower) backing the overlay, needed for
    /// container-scoped cleanup via `container_mounts`.
    temp_mount_points: Vec<String>,
    /// dm-verity device paths that need to be destroyed during cleanup
    verity_devices: Vec<String>,
}

/// Handle multi-layer storage by creating the overlay device.
/// Returns None if the storage is not a multi-layer storage.
/// Returns Some(Ok(result)) if successfully processed.
/// Returns Some(Err(e)) if there was an error.
async fn handle_multi_layer_storage(
    logger: &Logger,
    storage: &Storage,
    storages: &[Storage],
    sandbox: &Arc<Mutex<Sandbox>>,
    cid: &Option<String>,
    processed_mount_points: &HashSet<String>,
) -> Result<Option<MultiLayerProcessResult>> {
    if !is_multi_layer_storage(storage) {
        return Ok(None);
    }

    // Skip if already processed as part of a previous multi-layer group
    if processed_mount_points.contains(&storage.mount_point) {
        return Ok(None);
    }

    info!(
        logger,
        "Processing multi-layer EROFS storage";
        "mount-point" => &storage.mount_point,
        "source" => &storage.source,
        "driver" => &storage.driver,
        "fstype" => &storage.fstype,
    );

    let result = handle_multi_layer_erofs_group(storage, storages, cid, sandbox, logger).await?;

    // Create device for the mount point
    let device = new_device(result.mount_point.clone())?;

    Ok(Some(MultiLayerProcessResult {
        device,
        processed_mount_points: result.processed_mount_points,
        temp_mount_points: result.temp_mount_points,
        verity_devices: result.verity_devices,
    }))
}

/// Update sandbox storage with the created device.
/// Handles cleanup on failure.
async fn update_storage_device(
    sandbox: &Arc<Mutex<Sandbox>>,
    mount_point: &str,
    device: Arc<dyn StorageDevice>,
    logger: &Logger,
) -> Result<()> {
    if let Err(device) = sandbox
        .lock()
        .await
        .update_sandbox_storage(mount_point, device)
    {
        error!(logger, "failed to update device for storage"; "mount-point" => mount_point);
        if let Err(e) = sandbox
            .lock()
            .await
            .remove_sandbox_storage(mount_point)
            .await
        {
            warn!(logger, "failed to remove dummy sandbox storage"; "error" => ?e);
        }
        if let Err(e) = device.cleanup() {
            error!(logger, "failed to clean state for storage device"; "mount-point" => mount_point, "error" => ?e);
        }
        return Err(anyhow!(
            "failed to update device for storage: {}",
            mount_point
        ));
    }
    Ok(())
}

// add_storages takes a list of storages passed by the caller, and perform the
// associated operations such as waiting for the device to show up, and mount
// it to a specific location, according to the type of handler chosen, and for
// each storage.
#[instrument]
pub async fn add_storages(
    logger: Logger,
    storages: Vec<Storage>,
    sandbox: &Arc<Mutex<Sandbox>>,
    cid: Option<String>,
    is_pod_sandbox: bool,
) -> Result<Vec<String>> {
    let mut mount_list = Vec::new();
    let mut processed_mount_points = HashSet::new();

    for storage in &storages {
        // Try multi-layer storage handling first
        if let Some(result) = handle_multi_layer_storage(
            &logger,
            storage,
            &storages,
            sandbox,
            &cid,
            &processed_mount_points,
        )
        .await?
        {
            // Register all processed mount points
            for mp in &result.processed_mount_points {
                processed_mount_points.insert(mp.clone());
            }

            // Add sandbox storage for each mount point in the group.
            // Derive the shared flag from the matching storage in the
            // group rather than assuming all members share the trigger's
            // flag.
            for mp in &result.processed_mount_points {
                let shared = storages
                    .iter()
                    .find(|s| s.mount_point == *mp)
                    .map_or(storage.shared, |s| s.shared);
                let state = sandbox.lock().await.add_sandbox_storage(mp, shared).await;

                // Only update device for the first occurrence
                if state.ref_count().await == 1 {
                    update_storage_device(sandbox, mp, result.device.clone(), &logger).await?;
                }
            }

            // Add the primary mount point to the list first, followed by
            // the temporary backing mounts (upper, lower-*).  Cleanup
            // iterates in order, so the overlay target is unmounted before
            // the mounts it depends on.
            if let Some(path) = result.device.path() {
                if !path.is_empty() {
                    mount_list.push(path.to_string());
                }
            }
            mount_list.extend(result.temp_mount_points);
            mount_list.extend(result.verity_devices.clone());

            // Record verity devices for cleanup
            if let Some(ref cid) = cid {
                if !result.verity_devices.is_empty() {
                    let mut sandbox_guard = sandbox.lock().await;
                    sandbox_guard
                        .container_verity_devices
                        .entry(cid.clone())
                        .or_insert_with(Vec::new)
                        .extend(result.verity_devices.clone());
                }
            }

            continue;
        }

        // Skip if already processed as part of multi-layer group
        if processed_mount_points.contains(&storage.mount_point) {
            continue;
        }

        // Standard storage handling
        let path = storage.mount_point.clone();
        // Wait before reserving storage so cancellation cannot leave a placeholder.
        let setup_lock = lock_storage_target(&path).await?;
        let state = sandbox
            .lock()
            .await
            .add_sandbox_storage(&path, storage.shared)
            .await;
        if state.ref_count().await > 1 {
            if let Some(p) = state.path() {
                if !p.is_empty() {
                    note_container_mount(sandbox, &cid, p).await;
                    mount_list.push(p.to_string());
                }
            }
            // The device already exists, but its files may not be the
            // group's yet.
            await_ownership(sandbox, &path, &logger).await?;
            continue;
        }

        // The runtime gives a request up after a while, and the server drops
        // this future then, wherever it waits: a volume of many files takes
        // longer than that to be given its group. What the handler has mounted
        // it unmounts itself; the reservation is released here, before anybody
        // else is let at this mount point, who would take it for a device.
        let reserved = scopeguard::guard(
            (sandbox.clone(), path.clone(), logger.clone(), setup_lock),
            |(sandbox, path, logger, setup_lock)| {
                release_reserved_storage(sandbox, path, logger, setup_lock)
            },
        );

        // Create device using handler
        let device = if let Some(handler) = STORAGE_HANDLERS.handler(&storage.driver) {
            let logger =
                logger.new(o!("subsystem" => "storage", "storage-type" => storage.driver.clone()));
            let mut ctx = StorageContext {
                cid: &cid,
                is_pod_sandbox,
                logger: &logger,
                sandbox,
            };
            handler.create_device(storage.clone(), &mut ctx).await
        } else {
            Err(anyhow!(
                "Failed to find the storage handler {}",
                storage.driver
            ))
        };
        let (_, _, _, _setup_lock) = scopeguard::ScopeGuard::into_inner(reserved);

        match device {
            Ok(device) => {
                update_storage_device(sandbox, &path, device.clone(), &logger).await?;
                if let Some(p) = device.path() {
                    if !p.is_empty() {
                        note_container_mount(sandbox, &cid, p).await;
                        mount_list.push(p.to_string());
                    }
                }
                await_ownership(sandbox, &path, &logger).await?;
            }
            Err(e) => {
                error!(logger, "failed to create device for storage"; "error" => ?e);
                if let Err(e) = sandbox.lock().await.remove_sandbox_storage(&path).await {
                    warn!(logger, "failed to remove dummy sandbox storage"; "error" => ?e);
                }
                return Err(e);
            }
        }
    }

    Ok(mount_list)
}

/// Records a storage as one of its container's as soon as the container holds
/// it. A request that is given up later returns no list of them, and removing
/// the container would leave them mounted: the runtime takes a volume's disk
/// away then, and the next container found the mount of a disk that is gone.
async fn note_container_mount(sandbox: &Arc<Mutex<Sandbox>>, cid: &Option<String>, path: &str) {
    if let Some(cid) = cid {
        sandbox
            .lock()
            .await
            .container_mounts
            .entry(cid.clone())
            .or_default()
            .push(path.to_string());
    }
}

/// Removes the placeholder of a storage whose creation was given up. Called
/// where nothing can be waited for, so a task does it, and keeps the lock of
/// the mount point until it is done.
fn release_reserved_storage(
    sandbox: Arc<Mutex<Sandbox>>,
    path: String,
    logger: Logger,
    setup_lock: OwnedMutexGuard<()>,
) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    runtime.spawn(async move {
        let _setup_lock = setup_lock;
        warn!(logger, "the creation of a storage was given up"; "mount-point" => &path);
        if let Err(e) = sandbox.lock().await.remove_sandbox_storage(&path).await {
            warn!(logger, "failed to remove the placeholder of a storage";
                "mount-point" => &path, "error" => ?e);
        }
    });
}

pub(crate) fn new_device(path: String) -> Result<Arc<dyn StorageDevice>> {
    let device = StorageDeviceGeneric::new(path);
    Ok(Arc::new(device))
}

#[instrument]
pub(crate) fn common_storage_handler(logger: &Logger, storage: &Storage) -> Result<String> {
    let mount = mount_storage(logger, storage)?;
    set_ownership(logger, storage)?;
    scopeguard::ScopeGuard::into_inner(mount);
    Ok(storage.mount_point.clone())
}

fn mount_rollback_guard(
    logger: &Logger,
    path: Option<String>,
    flags: MsFlags,
) -> scopeguard::ScopeGuard<Option<String>, impl FnOnce(Option<String>)> {
    let logger = logger.clone();
    scopeguard::guard(path, move |path| {
        if let Some(path) = path {
            let result = if flags.contains(MsFlags::MS_BIND | MsFlags::MS_REC) {
                // Isolate replicated submounts from their source peers before
                // detaching the whole tree, including busy child mounts.
                nix::mount::mount(
                    None::<&str>,
                    path.as_str(),
                    None::<&str>,
                    MsFlags::MS_PRIVATE | MsFlags::MS_REC,
                    None::<&str>,
                )
                .and_then(|_| nix::mount::umount2(path.as_str(), nix::mount::MntFlags::MNT_DETACH))
                .context("failed to detach recursive bind mount")
            } else {
                remove_mounts(std::slice::from_ref(&path))
            };
            if let Err(e) = result {
                error!(logger, "failed to roll back storage mount";
                    "mount-point" => path, "error" => ?e);
            }
        }
    })
}

fn split_lowerdirs(lowerdirs: &str) -> Vec<String> {
    let mut dirs = vec![String::new()];
    let mut chars = lowerdirs.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next @ (':' | '\\')) = chars.peek().copied() {
                dirs.last_mut().unwrap().push(next);
                chars.next();
                continue;
            }
        } else if ch == ':' {
            dirs.push(String::new());
            continue;
        }
        dirs.last_mut().unwrap().push(ch);
    }

    dirs
}

fn mount_overlay_new_api(storage: &Storage) -> Result<()> {
    let fs_fd = fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC)?;
    let mut flags = MsFlags::empty();

    for option in &storage.options {
        if let Some(lowerdirs) = option.strip_prefix("lowerdir=") {
            for lowerdir in split_lowerdirs(lowerdirs) {
                fsconfig_set_string(fs_fd.as_fd(), "lowerdir+", lowerdir)?;
            }
        } else if !option.contains('=') {
            if let Some(next) = parse_mount_flags(flags, option) {
                flags = next;
            } else {
                fsconfig_set_flag(fs_fd.as_fd(), option)?;
            }
        } else if let Some((key, value)) = option.split_once('=') {
            fsconfig_set_string(fs_fd.as_fd(), key, value)?;
        }
    }

    let mut attrs = MountAttrFlags::empty();
    if flags.contains(MsFlags::MS_RDONLY) {
        attrs.insert(MountAttrFlags::MOUNT_ATTR_RDONLY);
    }
    if flags.contains(MsFlags::MS_NOSUID) {
        attrs.insert(MountAttrFlags::MOUNT_ATTR_NOSUID);
    }
    if flags.contains(MsFlags::MS_NODEV) {
        attrs.insert(MountAttrFlags::MOUNT_ATTR_NODEV);
    }
    if flags.contains(MsFlags::MS_NOEXEC) {
        attrs.insert(MountAttrFlags::MOUNT_ATTR_NOEXEC);
    }
    if flags.contains(MsFlags::MS_NODIRATIME) {
        attrs.insert(MountAttrFlags::MOUNT_ATTR_NODIRATIME);
    }
    if flags.contains(MsFlags::MS_STRICTATIME) {
        attrs.insert(MountAttrFlags::MOUNT_ATTR_STRICTATIME);
    } else if flags.contains(MsFlags::MS_NOATIME) {
        attrs.insert(MountAttrFlags::MOUNT_ATTR_NOATIME);
    } else if flags.contains(MsFlags::MS_RELATIME) {
        attrs.insert(MountAttrFlags::MOUNT_ATTR_RELATIME);
    }

    fsconfig_create(fs_fd.as_fd())?;
    let mount_fd = fsmount(fs_fd.as_fd(), FsMountFlags::FSMOUNT_CLOEXEC, attrs)?;
    move_mount(
        mount_fd.as_fd(),
        "",
        CWD,
        storage.mount_point.as_str(),
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )?;
    Ok(())
}

async fn lock_storage_target(path: &str) -> Result<OwnedMutexGuard<()>> {
    let absolute_path = std::path::absolute(path).context("Could not resolve mountpoint")?;
    // Resolve aliases even when the destination has not been created yet.
    let canonical_path =
        safe_path::scoped_join("/", absolute_path).context("Could not resolve mountpoint")?;
    let lock = {
        let mut locks = STORAGE_MOUNT_LOCKS
            .lock()
            .map_err(|e| anyhow!("storage mount lock registry poisoned: {}", e))?;
        locks.retain(|_, lock| lock.strong_count() != 0);
        let lock = locks
            .get(&canonical_path)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| Arc::new(Mutex::new(())));
        locks.insert(canonical_path, Arc::downgrade(&lock));
        lock
    };
    Ok(lock.lock_owned().await)
}

// mount_storage performs the mount described by the storage structure.
#[instrument]
fn mount_storage(
    logger: &Logger,
    storage: &Storage,
) -> Result<scopeguard::ScopeGuard<Option<String>, impl FnOnce(Option<String>)>> {
    let logger = logger.new(o!("subsystem" => "mount"));

    // There's a special mechanism to create mountpoint from a `sharedfs` instance before
    // starting the kata-agent. Check for such cases.
    if storage.source == KATA_SHAREDFS_GUEST_PREMOUNT_TAG && is_mounted(&storage.mount_point)? {
        warn!(
            logger,
            "{} already mounted on {}, ignoring...",
            KATA_SHAREDFS_GUEST_PREMOUNT_TAG,
            &storage.mount_point
        );
        return Ok(mount_rollback_guard(&logger, None, MsFlags::empty()));
    }

    let mount_path = Path::new(&storage.mount_point);
    let src_path = Path::new(&storage.source);
    create_mount_destination(src_path, mount_path, "", &storage.fstype)
        .context("Could not create mountpoint")?;

    let mount_options = parse_mount_options(&storage.options);
    if storage.fstype == "overlay"
        && matches!(&mount_options, Err(MountError::MountOptionTooBig))
        && storage.options.iter().any(|option| {
            option
                .strip_prefix("lowerdir=")
                .is_some_and(|lowerdirs| split_lowerdirs(lowerdirs).len() > 1)
        })
    {
        mount_overlay_new_api(storage).context("failed to mount overlay with new mount API")?;
        return Ok(mount_rollback_guard(
            &logger,
            Some(storage.mount_point.clone()),
            MsFlags::empty(),
        ));
    }

    let (flags, options) = mount_options?;
    // Remount and bind operations take precedence over propagation changes.
    let propagation_only = flags.intersects(
        MsFlags::MS_SHARED | MsFlags::MS_PRIVATE | MsFlags::MS_SLAVE | MsFlags::MS_UNBINDABLE,
    ) && !flags.intersects(MsFlags::MS_REMOUNT | MsFlags::MS_BIND);
    info!(logger, "mounting storage";
        "mount-source" => src_path.display(),
        "mount-destination" => mount_path.display(),
        "mount-fstype"  => storage.fstype.as_str(),
        "mount-options" => options.as_str(),
    );

    let mount_result = baremount_with_result(
        src_path,
        mount_path,
        storage.fstype.as_str(),
        flags,
        options.as_str(),
        &logger,
    )?;
    Ok(mount_rollback_guard(
        &logger,
        (mount_result == MountResult::Mounted
            && !flags.contains(MsFlags::MS_REMOUNT)
            && !propagation_only)
            .then(|| storage.mount_point.clone()),
        flags,
    ))
}

#[instrument]
pub(crate) fn parse_options(option_list: &[String]) -> HashMap<String, String> {
    let mut options = HashMap::new();
    for opt in option_list {
        let fields: Vec<&str> = opt.split('=').collect();
        if fields.len() == 2 {
            options.insert(fields[0].to_string(), fields[1].to_string());
        }
    }
    options
}

/// The files a storage wants to be given to a group, below a directory.
#[derive(Debug)]
struct OwnershipChange {
    path: PathBuf,
    uid: Option<Uid>,
    gid: Option<Gid>,
    read_only: bool,
}

/// What a change of ownership has looked at and had to change so far, and
/// whether it is to stop.
#[derive(Debug, Default)]
struct OwnershipProgress {
    entries: AtomicU64,
    changed: AtomicU64,
    stop: AtomicBool,
}

/// How a change of ownership ended: what went wrong, and the error of the
/// system if it was one, which those who wait are given again as it was.
type OwnershipResult = std::result::Result<(), (String, Option<nix::errno::Errno>)>;

fn ownership_error(
    path: &str,
    (message, errno): (String, Option<nix::errno::Errno>),
) -> anyhow::Error {
    let message = format!("change the ownership of {}: {}", path, message);
    match errno {
        Some(errno) => anyhow::Error::new(errno).context(message),
        None => anyhow!(message),
    }
}

/// A change of ownership that runs on a thread of its own.
struct OwnershipJob {
    progress: Arc<OwnershipProgress>,
    /// Its result, when it has ended.
    done: tokio::sync::watch::Receiver<Option<OwnershipResult>>,
    /// Whether the sandbox holds the storage for it, when no container does.
    held: bool,
}

/// How far a change of ownership is.
#[derive(Debug, PartialEq)]
enum OwnershipState {
    /// There is none to ask after.
    Unknown,
    /// Not through when the patience of the request was, after so many entries.
    Pending(u64),
    Done(OwnershipResult),
}

impl OwnershipChange {
    fn run(&self, progress: &OwnershipProgress) -> Result<()> {
        change_ownership_below(&self.path, self.uid, self.gid, self.read_only, progress)
    }

    fn done_key(&self) -> (String, u32, bool) {
        (
            self.path.display().to_string(),
            self.gid.map_or(u32::MAX, Gid::as_raw),
            self.read_only,
        )
    }
}

/// The change of ownership a storage asks for, if it asks for one.
fn ownership_change(logger: &Logger, storage: &Storage) -> Result<Option<OwnershipChange>> {
    // If fsGroup is not set, skip performing ownership change
    if storage.fs_group.is_none() {
        return Ok(None);
    }

    let fs_group = storage.fs_group();
    let read_only = storage.options.contains(&String::from("ro"));
    let mount_path = Path::new(&storage.mount_point);
    let metadata = mount_path.metadata().inspect_err(|err| {
        error!(logger, "failed to obtain metadata for mount path";
            "mount-path" => mount_path.to_str(),
            "error" => err.to_string(),
        )
    })?;

    if fs_group.group_change_policy == FSGroupChangePolicy::OnRootMismatch.into()
        && metadata.gid() == fs_group.group_id
    {
        let mut mask = if read_only { RO_MASK } else { RW_MASK };
        mask |= EXEC_MASK;

        // With fsGroup change policy to OnRootMismatch, if the current
        // gid of the mount path root directory matches the desired gid
        // and the current permission of mount path root directory is correct,
        // then ownership change will be skipped.
        let current_mode = metadata.permissions().mode();
        if (mask & current_mode == mask) && (current_mode & MODE_SETGID != 0) {
            info!(logger, "skipping ownership change for volume";
                "mount-path" => mount_path.to_str(),
                "fs-group" => fs_group.group_id.to_string(),
            );
            return Ok(None);
        }
    }

    info!(logger, "performing recursive ownership change";
        "mount-path" => mount_path.to_str(),
        "fs-group" => fs_group.group_id.to_string(),
    );
    Ok(Some(OwnershipChange {
        path: mount_path.to_path_buf(),
        uid: None,
        gid: Some(Gid::from_raw(fs_group.group_id)),
        read_only,
    }))
}

#[instrument]
pub fn set_ownership(logger: &Logger, storage: &Storage) -> Result<()> {
    let logger = logger.new(o!("subsystem" => "mount", "fn" => "set_ownership"));

    if let Some(change) = ownership_change(&logger, storage)? {
        change.run(&OwnershipProgress::default())?;
    }
    Ok(())
}

/// set_ownership() for a volume that may have millions of files, which take
/// minutes, and longer than the runtime waits for a container.
///
/// The change runs on a thread of its own: on a worker it kept an agent with
/// one CPU from answering anything. It is waited for as long as the request
/// has patience. If it is not through then, this returns all the same, and
/// await_ownership() says so: the volume stays mounted, the change goes on,
/// and the next request for the volume waits for the same change.
pub async fn set_ownership_stoppable(logger: &Logger, storage: &Storage) -> Result<()> {
    let logger = logger.new(o!("subsystem" => "mount", "fn" => "set_ownership"));

    let Some(change) = ownership_change(&logger, storage)? else {
        return Ok(());
    };
    let done_key = change.done_key();
    if ownership_done().contains(&done_key) {
        info!(logger, "the volume was given to its group in this sandbox already";
            "mount-path" => &storage.mount_point);
        return Ok(());
    }

    let path = storage.mount_point.clone();
    let started = Instant::now();
    let progress = Arc::new(OwnershipProgress::default());
    let (tell, done) = tokio::sync::watch::channel(None);
    let (walking, walked) = std::sync::mpsc::channel::<()>();
    {
        let progress = progress.clone();
        let logger = logger.clone();
        let path = path.clone();
        tokio::task::spawn_blocking(move || {
            let _walking = walking;
            let result = change.run(&progress);
            let entries = progress.entries.load(Ordering::Relaxed);
            let changed = progress.changed.load(Ordering::Relaxed);
            let seconds = started.elapsed().as_secs();
            match &result {
                Ok(()) => {
                    ownership_done().insert(done_key);
                    info!(logger, "changed the ownership of a volume"; "mount-path" => &path,
                        "entries" => entries, "changed" => changed, "seconds" => seconds);
                }
                Err(e) => {
                    warn!(logger, "the change of ownership of a volume ended"; "mount-path" => &path,
                        "entries" => entries, "changed" => changed, "seconds" => seconds,
                        "error" => format!("{e:#}"));
                }
            }
            let _ = tell.send(Some(result.map_err(|e| {
                (
                    format!("{:#}", e),
                    e.downcast_ref::<nix::errno::Errno>().copied(),
                )
            })));
        });
    }
    ownership_jobs().insert(
        path.clone(),
        OwnershipJob {
            progress: progress.clone(),
            done,
            held: false,
        },
    );

    // A request that is given up all the same, here, unmounts the volume as
    // it is dropped: the change has to have stopped by then.
    let given_up = scopeguard::guard(
        (progress, walked, path.clone()),
        |(progress, walked, path)| {
            progress.stop.store(true, Ordering::Relaxed);
            // It answers by ending, which closes the channel.
            let _ = walked.recv_timeout(OWNERSHIP_STOP_TIMEOUT);
            ownership_jobs().remove(&path);
        },
    );
    let state = ownership_state(&path).await;
    scopeguard::ScopeGuard::into_inner(given_up);

    match state {
        OwnershipState::Done(result) => {
            ownership_jobs().remove(&path);
            result.map_err(|e| ownership_error(&path, e))
        }
        OwnershipState::Pending(_) | OwnershipState::Unknown => Ok(()),
    }
}

fn ownership_jobs() -> std::sync::MutexGuard<'static, HashMap<String, OwnershipJob>> {
    OWNERSHIP_JOBS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn ownership_done() -> std::sync::MutexGuard<'static, HashSet<(String, u32, bool)>> {
    OWNERSHIP_DONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Waits for the change of ownership of the volume at `path`, as long as the
/// request has patience.
async fn ownership_state(path: &str) -> OwnershipState {
    let (mut done, progress) = match ownership_jobs().get(path) {
        Some(job) => (job.done.clone(), job.progress.clone()),
        None => return OwnershipState::Unknown,
    };
    let result = async {
        loop {
            let so_far = done.borrow().clone();
            if let Some(result) = so_far {
                return result;
            }
            if done.changed().await.is_err() {
                return Err(("it ended without a result".to_string(), None));
            }
        }
    };
    let patience = OWNERSHIP_PATIENCE
        .try_with(|patience| *patience)
        .ok()
        .flatten();
    match patience {
        None => OwnershipState::Done(result.await),
        Some(patience) => {
            match tokio::time::timeout_at(tokio::time::Instant::from_std(patience), result).await {
                Ok(result) => OwnershipState::Done(result),
                Err(_) => OwnershipState::Pending(progress.entries.load(Ordering::Relaxed)),
            }
        }
    }
}

/// What a container that has taken the storage at `path` does about the
/// change of ownership of it.
///
/// Through: the container goes on, and the sandbox lets go of the storage if
/// it held it. Not through: the sandbox holds the storage, which would be
/// unmounted when the container that cannot be created is removed, and the
/// error says that the container can be asked for again.
async fn await_ownership(sandbox: &Arc<Mutex<Sandbox>>, path: &str, logger: &Logger) -> Result<()> {
    match ownership_state(path).await {
        OwnershipState::Unknown => Ok(()),
        OwnershipState::Done(result) => {
            let held = ownership_jobs().remove(path).is_some_and(|job| job.held);
            if held {
                if let Err(e) = sandbox.lock().await.remove_sandbox_storage(path).await {
                    warn!(logger, "failed to let go of a storage"; "mount-point" => path, "error" => ?e);
                }
            }
            result.map_err(|e| ownership_error(path, e))
        }
        OwnershipState::Pending(entries) => {
            let hold = ownership_jobs()
                .get_mut(path)
                .is_some_and(|job| !std::mem::replace(&mut job.held, true));
            if hold {
                sandbox.lock().await.add_sandbox_storage(path, false).await;
            }
            Err(anyhow!(
                "{KATA_VOLUME_OWNERSHIP_PENDING}: the files of the volume at {path} are still \
                 being given to the group of the pod, {entries} so far; the container can be \
                 created when that is done"
            ))
        }
    }
}

/// Stops the changes of ownership, and lets go of the storages the sandbox
/// holds for them, which unmounts those no container has: what was changed is
/// written to the volume before the sandbox is gone.
pub async fn stop_ownership_changes(sandbox: &mut Sandbox, logger: &Logger) {
    let jobs: Vec<(String, OwnershipJob)> = ownership_jobs().drain().collect();
    for (path, mut job) in jobs {
        job.progress.stop.store(true, Ordering::Relaxed);
        let ended = async {
            while job.done.borrow().is_none() {
                if job.done.changed().await.is_err() {
                    break;
                }
            }
        };
        if tokio::time::timeout(OWNERSHIP_STOP_TIMEOUT, ended)
            .await
            .is_err()
        {
            warn!(logger, "a change of ownership did not stop"; "mount-point" => &path);
        }
        if job.held {
            if let Err(e) = sandbox.remove_sandbox_storage(&path).await {
                warn!(logger, "failed to let go of a storage"; "mount-point" => &path, "error" => ?e);
            }
        }
    }
}

#[cfg(test)]
pub fn recursive_ownership_change(
    path: &Path,
    uid: Option<Uid>,
    gid: Option<Gid>,
    read_only: bool,
) -> Result<()> {
    change_ownership_below(path, uid, gid, read_only, &OwnershipProgress::default())
}

/// The entries of a directory before the directory, so the one the volume is
/// mounted at comes last: a change that did not end is seen there, and done
/// again.
fn change_ownership_below(
    path: &Path,
    uid: Option<Uid>,
    gid: Option<Gid>,
    read_only: bool,
    progress: &OwnershipProgress,
) -> Result<()> {
    if progress.stop.load(Ordering::Relaxed) {
        return Err(anyhow!(
            "the change of ownership was stopped at {} after {} entries",
            path.display(),
            progress.entries.load(Ordering::Relaxed)
        ));
    }

    // We do not want to change the permission of the underlying file
    // using symlink. Hence we skip symlinks from recursive ownership
    // and permission changes. Asked before anything else: what a link leads
    // to may be a directory above it, which has no end.
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Ok(());
    }

    let mut mask = if read_only { RO_MASK } else { RW_MASK };
    if metadata.is_dir() {
        for entry in fs::read_dir(path)? {
            change_ownership_below(entry?.path().as_path(), uid, gid, read_only, progress)?;
        }
        mask |= EXEC_MASK;
        mask |= MODE_SETGID;
    }
    progress.entries.fetch_add(1, Ordering::Relaxed);

    // Most entries of a volume that was changed before are as wanted, and
    // cost no more than having been looked at: a volume with the policy
    // Always is gone through for every pod. Changing an owner to what it is
    // writes the inode all the same.
    let owned = uid.is_none_or(|uid| uid.as_raw() == metadata.uid())
        && gid.is_none_or(|gid| gid.as_raw() == metadata.gid());
    let mut mode = metadata.mode();
    if !owned {
        nix::unistd::chown(path, uid, gid)?;
        // It may have taken set-user-ID and set-group-ID away.
        mode = path.metadata()?.mode();
    }

    let permitted = gid.is_none() || mode & mask == mask;
    if !permitted {
        let mut permission = metadata.permissions();
        permission.set_mode(mode | mask);
        fs::set_permissions(path, permission)?;
    }
    if !owned || !permitted {
        progress.changed.fetch_add(1, Ordering::Relaxed);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mount::baremount;
    use anyhow::Error;
    use nix::mount::MsFlags;
    use protocols::agent::FSGroup;
    use std::fs::File;
    use tempfile::{tempdir, Builder};
    use test_utils::{
        skip_if_not_root, skip_loop_by_user, skip_loop_if_not_root, skip_loop_if_root, TestUserType,
    };

    fn run_ownership_change(change: &OwnershipChange) -> (u64, u64) {
        let progress = OwnershipProgress::default();
        change.run(&progress).unwrap();
        (
            progress.entries.load(Ordering::Relaxed),
            progress.changed.load(Ordering::Relaxed),
        )
    }

    #[test]
    fn test_ownership_change_leaves_what_is_right() {
        skip_if_not_root!();

        let root = tempdir().unwrap();
        let sub = root.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let file = sub.join("file");
        File::create(&file).unwrap();
        let change = OwnershipChange {
            path: root.path().to_path_buf(),
            uid: None,
            gid: Some(Gid::from_raw(3000)),
            read_only: false,
        };

        assert_eq!(run_ownership_change(&change), (3, 3));
        assert_eq!(fs::metadata(&file).unwrap().gid(), 3000);
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o660, 0o660);
        assert_eq!(fs::metadata(&sub).unwrap().mode() & 0o2770, 0o2770);
        assert_eq!(fs::metadata(root.path()).unwrap().gid(), 3000);

        assert_eq!(run_ownership_change(&change), (3, 0));

        // One file that is not as wanted is the only one changed.
        nix::unistd::chown(&file, None, Some(Gid::from_raw(0))).unwrap();
        assert_eq!(run_ownership_change(&change), (3, 1));
        assert_eq!(fs::metadata(&file).unwrap().gid(), 3000);
    }

    #[test]
    fn test_ownership_change_stops() {
        let root = tempdir().unwrap();
        File::create(root.path().join("file")).unwrap();
        let change = OwnershipChange {
            path: root.path().to_path_buf(),
            uid: None,
            gid: None,
            read_only: false,
        };

        let progress = OwnershipProgress::default();
        progress.stop.store(true, Ordering::Relaxed);
        let error = change.run(&progress).unwrap_err();
        assert!(error.to_string().contains("was stopped"), "{:#}", error);
    }

    #[tokio::test]
    async fn test_set_ownership_stoppable() {
        skip_if_not_root!();

        let logger = slog::Logger::root(slog::Discard, o!());
        let root = tempdir().unwrap();
        let file = root.path().join("file");
        File::create(&file).unwrap();
        let storage = Storage {
            mount_point: root.path().display().to_string(),
            fs_group: Some(FSGroup {
                group_id: 3000,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };

        set_ownership_stoppable(&logger, &storage).await.unwrap();
        assert_eq!(fs::metadata(&file).unwrap().gid(), 3000);
        assert_eq!(fs::metadata(root.path()).unwrap().mode() & 0o2770, 0o2770);
        assert!(!ownership_jobs().contains_key(&storage.mount_point));

        // Not again in this sandbox: a file that is not as wanted since is
        // left as it is.
        nix::unistd::chown(&file, None, Some(Gid::from_raw(0))).unwrap();
        set_ownership_stoppable(&logger, &storage).await.unwrap();
        assert_eq!(fs::metadata(&file).unwrap().gid(), 0);
    }

    #[test]
    fn test_ownership_patience() {
        assert!(ownership_patience(0).is_none());
        assert!(ownership_patience(-1).is_none());

        let now = Instant::now();
        let long = ownership_patience(30_000_000_000).unwrap() - now;
        assert!(long > Duration::from_secs(24) && long <= Duration::from_secs(26));
        let short = ownership_patience(4_000_000_000).unwrap() - now;
        assert!(short > Duration::from_secs(2) && short <= Duration::from_secs(4));
    }

    #[tokio::test]
    async fn test_await_ownership() {
        let logger = slog::Logger::root(slog::Discard, o!());
        let sandbox = Arc::new(Mutex::new(Sandbox::new(&logger).unwrap()));
        let root = tempdir().unwrap();
        let path = root.path().join("mount").display().to_string();

        // No change is under way.
        await_ownership(&sandbox, &path, &logger).await.unwrap();

        // A change that is not through: the sandbox takes the storage, once.
        sandbox.lock().await.add_sandbox_storage(&path, false).await;
        let progress = Arc::new(OwnershipProgress::default());
        progress.entries.store(7, Ordering::Relaxed);
        let (tell, done) = tokio::sync::watch::channel(None);
        ownership_jobs().insert(
            path.clone(),
            OwnershipJob {
                progress,
                done,
                held: false,
            },
        );
        let patience = Some(Instant::now());
        for _ in 0..2 {
            let error = OWNERSHIP_PATIENCE
                .scope(patience, await_ownership(&sandbox, &path, &logger))
                .await
                .unwrap_err();
            let error = error.to_string();
            assert!(
                error.starts_with(KATA_VOLUME_OWNERSHIP_PENDING),
                "{}",
                error
            );
            assert!(error.contains("7 so far"), "{}", error);
            let count = sandbox.lock().await.storages[&path].ref_count().await;
            assert_eq!(count, 2);
        }

        // Through: the sandbox lets go of it, and the container has it.
        tell.send(Some(Ok(()))).unwrap();
        OWNERSHIP_PATIENCE
            .scope(patience, await_ownership(&sandbox, &path, &logger))
            .await
            .unwrap();
        assert_eq!(sandbox.lock().await.storages[&path].ref_count().await, 1);
        assert!(!ownership_jobs().contains_key(&path));
    }

    #[tokio::test]
    async fn test_stop_ownership_changes() {
        let logger = slog::Logger::root(slog::Discard, o!());
        let mut sandbox = Sandbox::new(&logger).unwrap();
        let root = tempdir().unwrap();
        let path = root.path().join("mount").display().to_string();

        sandbox.add_sandbox_storage(&path, false).await;
        let progress = Arc::new(OwnershipProgress::default());
        let (tell, done) = tokio::sync::watch::channel(None);
        ownership_jobs().insert(
            path.clone(),
            OwnershipJob {
                progress: progress.clone(),
                done,
                held: true,
            },
        );
        let walk = tokio::task::spawn_blocking(move || {
            while !progress.stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(10));
            }
            tell.send(Some(Err(("stopped".to_string(), None)))).unwrap();
        });

        stop_ownership_changes(&mut sandbox, &logger).await;
        walk.await.unwrap();
        assert!(!sandbox.storages.contains_key(&path));
        assert!(!ownership_jobs().contains_key(&path));
    }

    #[tokio::test]
    async fn test_release_reserved_storage() {
        let logger = slog::Logger::root(slog::Discard, o!());
        let sandbox = Arc::new(Mutex::new(Sandbox::new(&logger).unwrap()));
        let root = tempdir().unwrap();
        let path = root.path().join("mount").display().to_string();

        let setup_lock = lock_storage_target(&path).await.unwrap();
        sandbox.lock().await.add_sandbox_storage(&path, true).await;
        release_reserved_storage(sandbox.clone(), path.clone(), logger.clone(), setup_lock);

        // The lock is free again when the placeholder is gone.
        let _setup_lock = lock_storage_target(&path).await.unwrap();
        assert!(!sandbox.lock().await.storages.contains_key(&path));
    }

    #[tokio::test]
    async fn test_add_storages_notes_container_mounts() {
        skip_if_not_root!();

        let logger = slog::Logger::root(slog::Discard, o!());
        let sandbox = Arc::new(Mutex::new(Sandbox::new(&logger).unwrap()));
        let root = tempdir().unwrap();
        let path = root.path().join("mount").display().to_string();
        let storages = vec![
            Storage {
                driver: kata_types::device::DRIVER_VIRTIOFS_TYPE.to_string(),
                source: "tmpfs".to_string(),
                fstype: "tmpfs".to_string(),
                mount_point: path.clone(),
                ..Default::default()
            },
            Storage {
                driver: "missing-handler".to_string(),
                mount_point: root.path().join("other").display().to_string(),
                ..Default::default()
            },
        ];

        // The second storage fails, and the first is the container's already.
        let cid = Some("container".to_string());
        add_storages(logger.clone(), storages, &sandbox, cid, false)
            .await
            .unwrap_err();
        assert_eq!(
            sandbox.lock().await.container_mounts["container"],
            std::slice::from_ref(&path)
        );

        assert!(sandbox
            .lock()
            .await
            .remove_sandbox_storage(&path)
            .await
            .unwrap());
        assert!(!matches!(is_mounted(&path), Ok(true)));
    }

    #[tokio::test]
    async fn test_failed_shared_storage_retry() {
        let logger = slog::Logger::root(slog::Discard, o!());
        for (driver, expected_error) in [
            ("missing-handler", "Failed to find the storage handler"),
            (
                kata_types::device::DRIVER_VIRTIOFS_TYPE,
                "need mount FS type",
            ),
        ] {
            let sandbox = Arc::new(Mutex::new(Sandbox::new(&logger).unwrap()));
            let root = tempdir().unwrap();
            let storage = Storage {
                driver: driver.to_string(),
                source: "tmpfs".to_string(),
                mount_point: root.path().join("mount").display().to_string(),
                shared: true,
                ..Default::default()
            };

            for _ in 0..2 {
                let error =
                    add_storages(logger.clone(), vec![storage.clone()], &sandbox, None, false)
                        .await
                        .unwrap_err();
                assert!(error.to_string().contains(expected_error), "{:#}", error);
                assert!(!sandbox
                    .lock()
                    .await
                    .storages
                    .contains_key(&storage.mount_point));
            }
        }
    }

    #[tokio::test]
    async fn test_shared_storage_mount_rollback_retry() {
        skip_if_not_root!();

        let logger = slog::Logger::root(slog::Discard, o!());
        let sandbox = Arc::new(Mutex::new(Sandbox::new(&logger).unwrap()));
        let root = tempdir().unwrap();
        let storage = Storage {
            driver: kata_types::device::DRIVER_VIRTIOFS_TYPE.to_string(),
            source: "tmpfs".to_string(),
            fstype: "tmpfs".to_string(),
            mount_point: root.path().join("mount").to_str().unwrap().to_string(),
            options: vec!["ro".to_string()],
            fs_group: Some(FSGroup {
                group_id: 1234,
                ..Default::default()
            })
            .into(),
            shared: true,
            ..Default::default()
        };
        scopeguard::defer! {
            if is_mounted(&storage.mount_point).unwrap() {
                nix::mount::umount(Path::new(&storage.mount_point)).unwrap();
            }
        }

        let error = add_storages(logger.clone(), vec![storage.clone()], &sandbox, None, false)
            .await
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<nix::errno::Errno>(),
            Some(&nix::errno::Errno::EROFS)
        );
        assert!(!is_mounted(&storage.mount_point).unwrap());
        assert!(!sandbox
            .lock()
            .await
            .storages
            .contains_key(&storage.mount_point));

        let writable_storage = Storage {
            options: vec![],
            ..storage.clone()
        };
        let mounts = add_storages(
            logger.clone(),
            vec![writable_storage],
            &sandbox,
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(mounts, vec![storage.mount_point.clone()]);
        assert!(is_mounted(&storage.mount_point).unwrap());
        assert_eq!(fs::metadata(&storage.mount_point).unwrap().gid(), 1234);

        assert!(!sandbox
            .lock()
            .await
            .remove_sandbox_storage(&storage.mount_point)
            .await
            .unwrap());
        assert!(is_mounted(&storage.mount_point).unwrap());
        let mounts = add_storages(logger, vec![storage.clone()], &sandbox, None, false)
            .await
            .unwrap();
        assert_eq!(mounts, vec![storage.mount_point.clone()]);
        assert!(is_mounted(&storage.mount_point).unwrap());
    }

    #[tokio::test]
    async fn test_storage_mount_rollback_on_ownership_error() {
        skip_if_not_root!();

        let logger = slog::Logger::root(slog::Discard, o!());
        let root = tempdir().unwrap();
        let mount_point = root.path().join("mount");
        let storage = Storage {
            source: "tmpfs".to_string(),
            fstype: "tmpfs".to_string(),
            mount_point: mount_point.to_str().unwrap().to_string(),
            options: vec!["ro".to_string()],
            fs_group: Some(FSGroup {
                group_id: 1234,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };
        scopeguard::defer! {
            if is_mounted(&storage.mount_point).unwrap() {
                nix::mount::umount(&mount_point).unwrap();
            }
        }

        let error = common_storage_handler(&logger, &storage).unwrap_err();
        assert_eq!(
            error.downcast_ref::<nix::errno::Errno>(),
            Some(&nix::errno::Errno::EROFS)
        );
        assert!(!is_mounted(&storage.mount_point).unwrap());

        nix::mount::mount(
            Some("tmpfs"),
            &mount_point,
            Some("tmpfs"),
            MsFlags::MS_RDONLY,
            None::<&str>,
        )
        .unwrap();
        for (source, options) in [
            ("tmpfs", vec!["ro".to_string()]),
            (KATA_SHAREDFS_GUEST_PREMOUNT_TAG, vec!["ro".to_string()]),
            ("tmpfs", vec!["ro".to_string(), "remount".to_string()]),
        ] {
            let storage = Storage {
                source: source.to_string(),
                options,
                ..storage.clone()
            };
            let error = common_storage_handler(&logger, &storage).unwrap_err();
            assert_eq!(
                error.downcast_ref::<nix::errno::Errno>(),
                Some(&nix::errno::Errno::EROFS)
            );
            assert!(is_mounted(&storage.mount_point).unwrap());
        }

        for option in [
            "private",
            "rprivate",
            "shared",
            "rshared",
            "slave",
            "rslave",
            "unbindable",
            "runbindable",
        ] {
            let storage = Storage {
                source: "none".to_string(),
                fstype: "none".to_string(),
                options: vec![option.to_string()],
                ..storage.clone()
            };
            let error = common_storage_handler(&logger, &storage).unwrap_err();
            assert_eq!(
                error.downcast_ref::<nix::errno::Errno>(),
                Some(&nix::errno::Errno::EROFS),
                "{option}: {error:#}"
            );
            assert!(is_mounted(&storage.mount_point).unwrap(), "{}", option);
        }
    }

    #[tokio::test]
    async fn test_storage_mount_rollback_on_bind_with_propagation() {
        skip_if_not_root!();

        let logger = slog::Logger::root(slog::Discard, o!());
        let root = tempdir().unwrap();
        let source = root.path().join("source");
        let mount_point = root.path().join("mount");
        fs::create_dir(&source).unwrap();
        nix::mount::mount(
            Some("tmpfs"),
            &source,
            Some("tmpfs"),
            MsFlags::MS_RDONLY,
            None::<&str>,
        )
        .unwrap();
        scopeguard::defer! {
            if is_mounted(mount_point.to_str().unwrap()).unwrap() {
                nix::mount::umount(&mount_point).unwrap();
            }
            nix::mount::umount(&source).unwrap();
        }

        for (bind, propagation) in [("bind", "private"), ("rbind", "rshared")] {
            let storage = Storage {
                source: source.to_str().unwrap().to_string(),
                fstype: "none".to_string(),
                mount_point: mount_point.to_str().unwrap().to_string(),
                options: vec![bind.to_string(), propagation.to_string()],
                fs_group: Some(FSGroup {
                    group_id: 1234,
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            };
            let error = common_storage_handler(&logger, &storage).unwrap_err();
            assert_eq!(
                error.downcast_ref::<nix::errno::Errno>(),
                Some(&nix::errno::Errno::EROFS),
                "{bind},{propagation}: {error:#}"
            );
            assert!(!is_mounted(&storage.mount_point).unwrap());
            assert!(is_mounted(source.to_str().unwrap()).unwrap());
        }
    }

    #[rstest::rstest]
    #[case::private(false)]
    #[case::shared(true)]
    #[tokio::test]
    async fn test_storage_mount_rollback_recursive_bind_tree(#[case] shared: bool) {
        skip_if_not_root!();

        let logger = slog::Logger::root(slog::Discard, o!());
        let root = tempdir().unwrap();
        let source = root.path().join("source");
        let mount_point = root.path().join("mount");
        fs::create_dir(&source).unwrap();
        nix::mount::mount(
            Some("tmpfs"),
            &source,
            Some("tmpfs"),
            MsFlags::empty(),
            None::<&str>,
        )
        .unwrap();
        scopeguard::defer! {
            if is_mounted(mount_point.to_str().unwrap()).unwrap() {
                nix::mount::mount(
                    None::<&str>,
                    &mount_point,
                    None::<&str>,
                    MsFlags::MS_PRIVATE | MsFlags::MS_REC,
                    None::<&str>,
                ).unwrap();
                nix::mount::umount2(&mount_point, nix::mount::MntFlags::MNT_DETACH).unwrap();
            }
            nix::mount::umount2(&source, nix::mount::MntFlags::MNT_DETACH).unwrap();
        }

        for relative in ["child", "child/grandchild"] {
            let child = source.join(relative);
            fs::create_dir(&child).unwrap();
            nix::mount::mount(
                Some("tmpfs"),
                &child,
                Some("tmpfs"),
                MsFlags::empty(),
                None::<&str>,
            )
            .unwrap();
        }
        for relative in ["child/grandchild", "child", ""] {
            nix::mount::mount(
                None::<&str>,
                &source.join(relative),
                None::<&str>,
                MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
                None::<&str>,
            )
            .unwrap();
        }
        let propagation = if shared {
            MsFlags::MS_SHARED
        } else {
            MsFlags::MS_PRIVATE
        };
        nix::mount::mount(
            None::<&str>,
            &source,
            None::<&str>,
            propagation | MsFlags::MS_REC,
            None::<&str>,
        )
        .unwrap();

        let storage = Storage {
            source: source.display().to_string(),
            fstype: "tmpfs".to_string(),
            mount_point: mount_point.display().to_string(),
            options: vec!["rbind".to_string()],
            fs_group: Some(FSGroup {
                group_id: 1234,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };
        for _ in 0..2 {
            let error = common_storage_handler(&logger, &storage).unwrap_err();
            assert_eq!(
                error.downcast_ref::<nix::errno::Errno>(),
                Some(&nix::errno::Errno::EROFS),
                "{error:#}"
            );
            for relative in ["", "child", "child/grandchild"] {
                assert!(!is_mounted(mount_point.join(relative).to_str().unwrap()).unwrap());
                assert!(is_mounted(source.join(relative).to_str().unwrap()).unwrap());
            }
        }

        let without_ownership = Storage {
            fs_group: None.into(),
            ..storage.clone()
        };
        common_storage_handler(&logger, &without_ownership).unwrap();
        let error = common_storage_handler(&logger, &storage).unwrap_err();
        assert_eq!(
            error.downcast_ref::<nix::errno::Errno>(),
            Some(&nix::errno::Errno::EROFS)
        );
        for relative in ["", "child", "child/grandchild"] {
            assert!(is_mounted(mount_point.join(relative).to_str().unwrap()).unwrap());
            assert!(is_mounted(source.join(relative).to_str().unwrap()).unwrap());
        }
    }

    #[rstest::rstest]
    #[case::ownership(false, true, false, false)]
    #[case::ephemeral_fsgid(true, true, false, false)]
    #[case::independent_target(false, false, false, false)]
    #[case::cancelled_waiter(false, true, true, false)]
    #[case::cancelled_symlink_waiter(false, true, true, true)]
    #[tokio::test]
    async fn test_storage_mount_rollback_with_concurrent_alias_setup(
        #[case] ephemeral: bool,
        #[case] aliased: bool,
        #[case] cancel_waiter: bool,
        #[case] symlink: bool,
    ) {
        struct PauseOwnership {
            ready: std::sync::mpsc::Sender<()>,
            resume: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        }

        impl slog::Drain for PauseOwnership {
            type Ok = ();
            type Err = slog::Never;

            fn log(
                &self,
                record: &slog::Record,
                _values: &slog::OwnedKVList,
            ) -> std::result::Result<(), slog::Never> {
                if record.msg().to_string() == "performing recursive ownership change" {
                    self.ready.send(()).unwrap();
                    self.resume
                        .lock()
                        .unwrap()
                        .recv_timeout(std::time::Duration::from_secs(10))
                        .unwrap();
                }
                Ok(())
            }
        }

        skip_if_not_root!();

        let logger = Logger::root(slog::Discard, o!());
        let sandbox = Arc::new(Mutex::new(Sandbox::new(&logger).unwrap()));
        let root = tempdir().unwrap();
        let mount_point = root.path().join("mount");
        let storage = Storage {
            driver: if ephemeral {
                kata_types::device::DRIVER_EPHEMERAL_TYPE
            } else {
                kata_types::device::DRIVER_VIRTIOFS_TYPE
            }
            .to_string(),
            source: "tmpfs".to_string(),
            fstype: "tmpfs".to_string(),
            mount_point: mount_point.to_str().unwrap().to_string(),
            options: vec![if ephemeral { "fsgid=invalid" } else { "ro" }.to_string()],
            fs_group: Some(FSGroup {
                group_id: 1234,
                ..Default::default()
            })
            .into(),
            shared: true,
            ..Default::default()
        };
        scopeguard::defer! {
            if is_mounted(&storage.mount_point).unwrap() {
                nix::mount::umount(&mount_point).unwrap();
            }
        }

        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let failing_logger = Logger::root(
            PauseOwnership {
                ready: ready_tx,
                resume: std::sync::Mutex::new(resume_rx),
            },
            o!(),
        );
        let failing_sandbox = sandbox.clone();
        let failing_storage = storage.clone();
        let failing_setup = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(add_storages(
                    failing_logger,
                    vec![failing_storage],
                    &failing_sandbox,
                    None,
                    false,
                ))
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();

        let alias = if symlink {
            let parent_alias = root.path().join("parent-alias");
            std::os::unix::fs::symlink(root.path(), &parent_alias).unwrap();
            parent_alias.join("mount")
        } else if aliased {
            root.path().join(".").join("mount")
        } else {
            root.path().join("other")
        }
        .display()
        .to_string();
        scopeguard::defer! {
            if is_mounted(&alias).unwrap() {
                nix::mount::umount(alias.as_str()).unwrap();
            }
        }
        let adopting_storage = Storage {
            driver: kata_types::device::DRIVER_VIRTIOFS_TYPE.to_string(),
            mount_point: alias.clone(),
            options: if ephemeral {
                vec![]
            } else {
                vec!["ro".to_string()]
            },
            fs_group: None.into(),
            ..storage.clone()
        };
        let mut adopting_setup = Box::pin(add_storages(
            logger.clone(),
            vec![adopting_storage.clone()],
            &sandbox,
            None,
            false,
        ));
        let first_poll = futures::poll!(adopting_setup.as_mut());
        let was_pending = first_poll.is_pending();
        if cancel_waiter {
            drop(adopting_setup);
            resume_tx.send(()).unwrap();
            assert!(failing_setup.join().unwrap().is_err());
            assert!(was_pending);
            assert!(!sandbox.lock().await.storages.contains_key(&alias));
            assert!(!is_mounted(&alias).unwrap());
            let mounts = add_storages(logger, vec![adopting_storage], &sandbox, None, false)
                .await
                .unwrap();
            assert_eq!(mounts, vec![alias.clone()]);
            assert!(is_mounted(&alias).unwrap());
            return;
        }
        resume_tx.send(()).unwrap();
        let error = failing_setup.join().unwrap().unwrap_err();
        if ephemeral {
            assert!(error.downcast_ref::<std::num::ParseIntError>().is_some());
        } else {
            assert_eq!(
                error.downcast_ref::<nix::errno::Errno>(),
                Some(&nix::errno::Errno::EROFS)
            );
        }
        assert_eq!(was_pending, aliased);
        let mounts = match first_poll {
            std::task::Poll::Ready(result) => result,
            std::task::Poll::Pending => adopting_setup.await,
        }
        .unwrap();
        assert_eq!(mounts, vec![alias.clone()]);
        assert!(sandbox.lock().await.storages.contains_key(&alias));
        assert!(is_mounted(&alias).unwrap());
    }

    #[rstest::rstest]
    #[case::new_mount(false)]
    #[case::remount(true)]
    #[tokio::test]
    async fn test_storage_mount_rollback_preserves_interleaved_alias_mount(#[case] remount: bool) {
        struct MountBeforeBaremount {
            mount_point: std::path::PathBuf,
        }

        impl slog::Drain for MountBeforeBaremount {
            type Ok = ();
            type Err = slog::Never;

            fn log(
                &self,
                record: &slog::Record,
                _values: &slog::OwnedKVList,
            ) -> std::result::Result<(), slog::Never> {
                // Reproduce another request mounting an alias between the two lookups.
                if record.msg().to_string() == "mounting storage" {
                    nix::mount::mount(
                        Some("tmpfs"),
                        &self.mount_point,
                        Some("tmpfs"),
                        MsFlags::MS_RDONLY,
                        None::<&str>,
                    )
                    .unwrap();
                }
                Ok(())
            }
        }

        skip_if_not_root!();

        let root = tempdir().unwrap();
        let mount_point = root.path().join("mount");
        let logger = Logger::root(
            MountBeforeBaremount {
                mount_point: root.path().join(".").join("mount"),
            },
            o!(),
        );
        let mut options = vec!["ro".to_string()];
        if remount {
            options.push("remount".to_string());
        }
        let storage = Storage {
            source: "tmpfs".to_string(),
            fstype: "tmpfs".to_string(),
            mount_point: mount_point.to_str().unwrap().to_string(),
            options,
            fs_group: Some(FSGroup {
                group_id: 1234,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };
        scopeguard::defer! {
            if is_mounted(&storage.mount_point).unwrap() {
                nix::mount::umount(&mount_point).unwrap();
            }
        }

        let error = common_storage_handler(&logger, &storage).unwrap_err();
        assert_eq!(
            error.downcast_ref::<nix::errno::Errno>(),
            Some(&nix::errno::Errno::EROFS)
        );
        assert!(is_mounted(&storage.mount_point).unwrap());
    }

    #[tokio::test]
    async fn test_mount_storage() {
        #[derive(Debug)]
        struct TestData<'a> {
            test_user: TestUserType,
            storage: Storage,
            error_contains: &'a str,

            make_source_dir: bool,
            make_mount_dir: bool,
            deny_mount_permission: bool,
        }

        impl Default for TestData<'_> {
            fn default() -> Self {
                TestData {
                    test_user: TestUserType::Any,
                    storage: Storage {
                        mount_point: "mnt".to_string(),
                        source: "src".to_string(),
                        fstype: "tmpfs".to_string(),
                        ..Default::default()
                    },
                    make_source_dir: true,
                    make_mount_dir: false,
                    deny_mount_permission: false,
                    error_contains: "",
                }
            }
        }

        let tests = &[
            TestData {
                test_user: TestUserType::NonRootOnly,
                error_contains: "EPERM: Operation not permitted",
                ..Default::default()
            },
            TestData {
                test_user: TestUserType::RootOnly,
                ..Default::default()
            },
            TestData {
                storage: Storage {
                    mount_point: "mnt".to_string(),
                    source: "src".to_string(),
                    fstype: "bind".to_string(),
                    ..Default::default()
                },
                make_source_dir: false,
                make_mount_dir: true,
                error_contains: "Could not create mountpoint",
                ..Default::default()
            },
            TestData {
                test_user: TestUserType::NonRootOnly,
                deny_mount_permission: true,
                error_contains: "Could not create mountpoint",
                ..Default::default()
            },
        ];

        for (i, d) in tests.iter().enumerate() {
            let msg = format!("test[{i}]: {d:?}");

            skip_loop_by_user!(msg, d.test_user);

            let drain = slog::Discard;
            let logger = slog::Logger::root(drain, o!());

            let tempdir = tempdir().unwrap();

            let source = tempdir.path().join(&d.storage.source);
            let mount_point = tempdir.path().join(&d.storage.mount_point);

            let storage = Storage {
                source: source.to_str().unwrap().to_string(),
                mount_point: mount_point.to_str().unwrap().to_string(),
                ..d.storage.clone()
            };

            if d.make_source_dir {
                fs::create_dir_all(&storage.source).unwrap();
            }
            if d.make_mount_dir {
                fs::create_dir_all(&storage.mount_point).unwrap();
            }

            if d.deny_mount_permission {
                fs::set_permissions(
                    mount_point.parent().unwrap(),
                    fs::Permissions::from_mode(0o000),
                )
                .unwrap();
            }

            let result = mount_storage(&logger, &storage);

            // restore permissions so tempdir can be cleaned up
            if d.deny_mount_permission {
                fs::set_permissions(
                    mount_point.parent().unwrap(),
                    fs::Permissions::from_mode(0o755),
                )
                .unwrap();
            }

            let result = result.map(scopeguard::ScopeGuard::into_inner);
            if result.is_ok() {
                nix::mount::umount(&mount_point).unwrap();
            }

            let msg = format!("{msg}: result: {result:?}");
            if d.error_contains.is_empty() {
                assert!(result.is_ok(), "{}", msg);
            } else {
                assert!(result.is_err(), "{}", msg);
                let error_msg = format!("{}", result.unwrap_err());
                assert!(error_msg.contains(d.error_contains), "{}", msg);
            }
        }
    }

    #[test]
    fn test_ownership_change_does_not_follow_links() {
        skip_if_not_root!();
        let outside = tempdir().unwrap();
        let kept = outside.path().join("kept");
        File::create(&kept).unwrap();
        let volume = tempdir().unwrap();
        File::create(volume.path().join("f")).unwrap();
        std::os::unix::fs::symlink(outside.path(), volume.path().join("out")).unwrap();
        std::os::unix::fs::symlink(volume.path(), volume.path().join("up")).unwrap();
        std::os::unix::fs::symlink("nowhere", volume.path().join("dangling")).unwrap();

        recursive_ownership_change(volume.path(), None, Some(Gid::from_raw(4321)), false).unwrap();

        let gid = |p: &Path| p.metadata().unwrap().gid();
        assert_eq!(gid(volume.path()), 4321);
        assert_eq!(gid(&volume.path().join("f")), 4321);
        assert_ne!(gid(outside.path()), 4321);
        assert_ne!(gid(&kept), 4321);
    }

    #[test]
    fn test_set_ownership() {
        skip_if_not_root!();

        let logger = slog::Logger::root(slog::Discard, o!());

        #[derive(Debug)]
        struct TestData<'a> {
            mount_path: &'a str,
            fs_group: Option<FSGroup>,
            read_only: bool,
            expected_group_id: u32,
            expected_permission: u32,
        }

        let tests = &[
            TestData {
                mount_path: "foo",
                fs_group: None,
                read_only: false,
                expected_group_id: 0,
                expected_permission: 0,
            },
            TestData {
                mount_path: "rw_mount",
                fs_group: Some(FSGroup {
                    group_id: 3000,
                    group_change_policy: FSGroupChangePolicy::Always.into(),
                    ..Default::default()
                }),
                read_only: false,
                expected_group_id: 3000,
                expected_permission: RW_MASK | EXEC_MASK | MODE_SETGID,
            },
            TestData {
                mount_path: "ro_mount",
                fs_group: Some(FSGroup {
                    group_id: 3000,
                    group_change_policy: FSGroupChangePolicy::OnRootMismatch.into(),
                    ..Default::default()
                }),
                read_only: true,
                expected_group_id: 3000,
                expected_permission: RO_MASK | EXEC_MASK | MODE_SETGID,
            },
        ];

        let tempdir = tempdir().expect("failed to create tmpdir");

        for (i, d) in tests.iter().enumerate() {
            let msg = format!("test[{i}]: {d:?}");

            let mount_dir = tempdir.path().join(d.mount_path);
            fs::create_dir(&mount_dir)
                .unwrap_or_else(|_| panic!("{}: failed to create root directory", msg));

            let directory_mode = mount_dir.as_path().metadata().unwrap().permissions().mode();
            let mut storage_data = Storage::new();
            if d.read_only {
                storage_data.set_options(vec!["foo".to_string(), "ro".to_string()]);
            }
            if let Some(fs_group) = d.fs_group.clone() {
                storage_data.set_fs_group(fs_group);
            }
            storage_data.mount_point = mount_dir.clone().into_os_string().into_string().unwrap();

            let result = set_ownership(&logger, &storage_data);
            assert!(result.is_ok());

            assert_eq!(
                mount_dir.as_path().metadata().unwrap().gid(),
                d.expected_group_id
            );
            assert_eq!(
                mount_dir.as_path().metadata().unwrap().permissions().mode(),
                (directory_mode | d.expected_permission)
            );
        }
    }

    #[test]
    fn test_recursive_ownership_change() {
        skip_if_not_root!();

        const COUNT: usize = 5;

        #[derive(Debug)]
        struct TestData<'a> {
            // Directory where the recursive ownership change should be performed on
            path: &'a str,

            // User ID for ownership change
            uid: u32,

            // Group ID for ownership change
            gid: u32,

            // Set when the permission should be read-only
            read_only: bool,

            // The expected permission of all directories after ownership change
            expected_permission_directory: u32,

            // The expected permission of all files after ownership change
            expected_permission_file: u32,
        }

        let tests = &[
            TestData {
                path: "no_gid_change",
                uid: 0,
                gid: 0,
                read_only: false,
                expected_permission_directory: 0,
                expected_permission_file: 0,
            },
            TestData {
                path: "rw_gid_change",
                uid: 0,
                gid: 3000,
                read_only: false,
                expected_permission_directory: RW_MASK | EXEC_MASK | MODE_SETGID,
                expected_permission_file: RW_MASK,
            },
            TestData {
                path: "ro_gid_change",
                uid: 0,
                gid: 3000,
                read_only: true,
                expected_permission_directory: RO_MASK | EXEC_MASK | MODE_SETGID,
                expected_permission_file: RO_MASK,
            },
        ];

        let tempdir = tempdir().expect("failed to create tmpdir");

        for (i, d) in tests.iter().enumerate() {
            let msg = format!("test[{i}]: {d:?}");

            let mount_dir = tempdir.path().join(d.path);
            fs::create_dir(&mount_dir)
                .unwrap_or_else(|_| panic!("{}: failed to create root directory", msg));

            let directory_mode = mount_dir.as_path().metadata().unwrap().permissions().mode();
            let mut file_mode: u32 = 0;

            // create testing directories and files
            for n in 1..COUNT {
                let nest_dir = mount_dir.join(format!("nested{n}"));
                fs::create_dir(&nest_dir)
                    .unwrap_or_else(|_| panic!("{}: failed to create nest directory", msg));

                for f in 1..COUNT {
                    let filename = nest_dir.join(format!("file{f}"));
                    File::create(&filename)
                        .unwrap_or_else(|_| panic!("{}: failed to create file", msg));
                    file_mode = filename.as_path().metadata().unwrap().permissions().mode();
                }
            }

            let uid = if d.uid > 0 {
                Some(Uid::from_raw(d.uid))
            } else {
                None
            };
            let gid = if d.gid > 0 {
                Some(Gid::from_raw(d.gid))
            } else {
                None
            };
            let result = recursive_ownership_change(&mount_dir, uid, gid, d.read_only);

            assert!(result.is_ok());

            assert_eq!(mount_dir.as_path().metadata().unwrap().gid(), d.gid);
            assert_eq!(
                mount_dir.as_path().metadata().unwrap().permissions().mode(),
                (directory_mode | d.expected_permission_directory)
            );

            for n in 1..COUNT {
                let nest_dir = mount_dir.join(format!("nested{n}"));
                for f in 1..COUNT {
                    let filename = nest_dir.join(format!("file{f}"));
                    let file = Path::new(&filename);

                    assert_eq!(file.metadata().unwrap().gid(), d.gid);
                    assert_eq!(
                        file.metadata().unwrap().permissions().mode(),
                        (file_mode | d.expected_permission_file)
                    );
                }

                let dir = Path::new(&nest_dir);
                assert_eq!(dir.metadata().unwrap().gid(), d.gid);
                assert_eq!(
                    dir.metadata().unwrap().permissions().mode(),
                    (directory_mode | d.expected_permission_directory)
                );
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn cleanup_storage() {
        skip_if_not_root!();

        let logger = slog::Logger::root(slog::Discard, o!());

        let tmpdir = Builder::new().tempdir().unwrap();
        let tmpdir_path = tmpdir.path().to_str().unwrap();

        let srcdir = Builder::new()
            .prefix("src")
            .tempdir_in(tmpdir_path)
            .unwrap();
        let srcdir_path = srcdir.path().to_str().unwrap();
        let empty_file = Path::new(srcdir_path).join("emptyfile");
        fs::write(&empty_file, "test").unwrap();

        let destdir = Builder::new()
            .prefix("dest")
            .tempdir_in(tmpdir_path)
            .unwrap();
        let destdir_path = destdir.path().to_str().unwrap();

        let emptydir = Builder::new()
            .prefix("empty")
            .tempdir_in(tmpdir_path)
            .unwrap();

        let s = StorageDeviceGeneric::default();
        assert!(s.cleanup().is_ok());

        let s = StorageDeviceGeneric::new("".to_string());
        assert!(s.cleanup().is_ok());

        let invalid_dir = emptydir
            .path()
            .join("invalid")
            .to_str()
            .unwrap()
            .to_string();
        let s = StorageDeviceGeneric::new(invalid_dir);
        assert!(s.cleanup().is_ok());

        assert!(bind_mount(srcdir_path, destdir_path, &logger).is_ok());

        let s = StorageDeviceGeneric::new(destdir_path.to_string());
        assert!(s.cleanup().is_ok());

        // fail to remove non-empty directory
        let s = StorageDeviceGeneric::new(srcdir_path.to_string());
        s.cleanup().unwrap_err();

        // remove a directory without umount
        fs::remove_file(&empty_file).unwrap();
        s.cleanup().unwrap();
    }

    fn bind_mount(src: &str, dst: &str, logger: &Logger) -> Result<(), Error> {
        let src_path = Path::new(src);
        let dst_path = Path::new(dst);

        baremount(src_path, dst_path, "bind", MsFlags::MS_BIND, "", logger)
    }
}
