// Copyright (c) 2026 fivetime
//
// SPDX-License-Identifier: Apache-2.0
//

//! Direct volumes the containers of a pod share.
//!
//! A plain direct volume is mounted in the guest once per container that asks
//! for it. Here the volume has one mount in the guest, every container binds
//! from it, and the registration can name:
//!
//! - `sharedInPod`: "true" selects this handling for a block volume. The
//!   device is plugged and mounted with the access the registration's own
//!   options give; a container that mounts it read-only gets a read-only bind
//!   and leaves the others their access.
//! - `subPath`: what of the volume to mount, relative to its root. The guest
//!   resolves it, and makes the directory if it is not there.
//! - `fsGroup`, `fsGroupChangePolicy`: as Kubernetes has them.
//!
//! A registration of type `tmpfs` has no device: `device` is the name the
//! volume goes by within the pod, and the guest mounts a tmpfs with the
//! registration's options.
//!
//! A registration of type `nfs` is an export, `device`, that the guest mounts
//! over the sandbox's storage network: an interface of the network namespace
//! whose name starts with `kata-stor`, which the containers do not get. The
//! registration of a sandbox ([`sandbox_exports`]) names the exports to mount
//! before any container runs, so that a failure is the sandbox's.

use std::{collections::HashMap, path::PathBuf};

use agent::{FSGroup, FSGroupChangePolicy, Storage};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE, Engine as _};
use hypervisor::device::device_manager::DeviceManager;
use kata_types::device::{DRIVER_EPHEMERAL_TYPE, DRIVER_NFS_TYPE, DRIVER_VOLUME_SUB_PATH_TYPE};
use kata_types::mount::{
    kata_guest_sandbox_dir, DirectVolumeMountInfo, KATA_BLOCK_VOLUME_CHECK_AND_GROW_FS,
    KATA_EPHEMERAL_VOLUME_TYPE, KATA_VOLUME_SUB_PATH,
};
use oci_spec::runtime as oci;
use rand::RngExt;
use tokio::sync::RwLock;

use crate::block_device::agent_storage_source_from_block_config;
use crate::volume::{
    direct_volumes::{
        get_direct_volume_path, volume_mount_info, KATA_DIRECT_VOLUME_TYPE, KATA_NFS_VOLUME_TYPE,
    },
    utils::{KATA_MOUNT_BIND_TYPE, KATA_MOUNT_RBIND_TYPE},
    Volume,
};

const METADATA_SHARED_IN_POD: &str = "sharedInPod";
const METADATA_SUB_PATH: &str = "subPath";
const METADATA_FS_GROUP: &str = "fsGroup";
const METADATA_FS_GROUP_CHANGE_POLICY: &str = "fsGroupChangePolicy";
const FS_GROUP_CHANGE_ON_ROOT_MISMATCH: &str = "OnRootMismatch";

pub(crate) fn is_shared_in_pod(mount_info: &DirectVolumeMountInfo) -> bool {
    mount_info
        .metadata
        .get(METADATA_SHARED_IN_POD)
        .is_some_and(|v| v == "true")
}

/// Have a container mount `sub_path` of the volume instead of all of it.
pub(crate) fn set_sub_path(mount_info: &mut DirectVolumeMountInfo, sub_path: String) -> Result<()> {
    if !is_shared_in_pod(mount_info) {
        return Err(anyhow!(
            "a sub path needs a direct volume with {METADATA_SHARED_IN_POD}"
        ));
    }
    if mount_info.metadata.contains_key(METADATA_SUB_PATH) {
        return Err(anyhow!("the volume has a {METADATA_SUB_PATH} already"));
    }
    mount_info
        .metadata
        .insert(METADATA_SUB_PATH.to_string(), sub_path);
    Ok(())
}

pub(super) fn fs_group(mount_info: &DirectVolumeMountInfo) -> Result<Option<FSGroup>> {
    let Some(gid) = mount_info.metadata.get(METADATA_FS_GROUP) else {
        return Ok(None);
    };
    let group_id = gid
        .parse::<u32>()
        .with_context(|| format!("parse {METADATA_FS_GROUP} {gid:?}"))?;
    let group_change_policy = match mount_info.metadata.get(METADATA_FS_GROUP_CHANGE_POLICY) {
        Some(policy) if policy == FS_GROUP_CHANGE_ON_ROOT_MISMATCH => {
            FSGroupChangePolicy::OnRootMismatch
        }
        _ => FSGroupChangePolicy::Always,
    };
    Ok(Some(FSGroup {
        group_id,
        group_change_policy,
    }))
}

fn shared_mount_point(volume_id: &str) -> String {
    format!(
        "{}/storage/{}",
        kata_guest_sandbox_dir(),
        URL_SAFE.encode(volume_id)
    )
}

/// Where in the guest a volume is mounted that the host knows by `volume_path`,
/// the bind source a container of the sandbox was given. Nothing if the path
/// does not name such a volume.
///
/// With `grow` the VM is told first that the host device has become larger.
pub async fn shared_volume_mount_point(
    device_manager: &RwLock<DeviceManager>,
    volume_path: &str,
    grow: bool,
) -> Result<Option<String>> {
    let Ok(mount_info) = volume_mount_info(volume_path) else {
        return Ok(None);
    };
    if !is_shared_in_pod(&mount_info) || mount_info.volume_type != KATA_DIRECT_VOLUME_TYPE {
        return Ok(None);
    }
    let device_manager = device_manager.read().await;
    let config = if grow {
        device_manager.resize_block_device(&mount_info.device).await
    } else {
        device_manager
            .find_block_device(&mount_info.device)
            .await
            .map(|(_, config)| config)
    }
    .with_context(|| format!("the device of {volume_path}"))?;
    Ok(Some(shared_mount_point(
        &agent_storage_source_from_block_config(&config)?,
    )))
}

/// The storages that put the volume in the guest and the mount that binds it
/// into the container.
///
/// `base` mounts the volume; its mount point is set here to one that depends
/// on the volume alone, so that the containers of the pod agree on it.
pub(crate) fn shared_mount(
    mut base: Storage,
    volume_id: &str,
    m: &oci::Mount,
    mount_info: &DirectVolumeMountInfo,
) -> Result<(Vec<Storage>, oci::Mount)> {
    let sandbox_dir = kata_guest_sandbox_dir();
    base.mount_point = shared_mount_point(volume_id);
    base.fs_group = fs_group(mount_info)?;
    // The host does not look into the filesystem, and may have made the
    // device larger while no VM had it.
    if base.fs_type == "ext4" && !base.options.iter().any(|o| o == "ro") {
        base.driver_options
            .push(KATA_BLOCK_VOLUME_CHECK_AND_GROW_FS.to_string());
    }

    let mut source = base.mount_point.clone();
    let mut storages = vec![base];

    if let Some(sub_path) = mount_info
        .metadata
        .get(METADATA_SUB_PATH)
        .filter(|p| !p.is_empty())
    {
        // Pinned per container: the guest resolves the path once, and a
        // container that renames or relinks it later changes nothing here.
        let pinned = format!(
            "{sandbox_dir}/sub-path/{:016x}",
            rand::rng().random::<u64>()
        );
        storages.push(Storage {
            driver: DRIVER_VOLUME_SUB_PATH_TYPE.to_string(),
            driver_options: vec![format!("{KATA_VOLUME_SUB_PATH}={sub_path}")],
            source,
            fs_type: KATA_MOUNT_BIND_TYPE.to_string(),
            mount_point: pinned.clone(),
            ..Default::default()
        });
        source = pinned;
    }

    let mut options = m.options().clone().unwrap_or_default();
    if !options
        .iter()
        .any(|o| o == KATA_MOUNT_BIND_TYPE || o == KATA_MOUNT_RBIND_TYPE)
    {
        options.push(KATA_MOUNT_BIND_TYPE.to_string());
    }
    let mut mount = oci::Mount::default();
    mount.set_destination(m.destination().clone());
    mount.set_typ(Some(KATA_MOUNT_BIND_TYPE.to_string()));
    mount.set_source(Some(PathBuf::from(source)));
    mount.set_options(Some(options));

    Ok((storages, mount))
}

/// A tmpfs of the guest's that the containers of the pod share.
pub(crate) struct GuestTmpfsVolume {
    storages: Vec<Storage>,
    mount: oci::Mount,
}

impl GuestTmpfsVolume {
    pub(crate) fn new(m: &oci::Mount, mount_info: &DirectVolumeMountInfo) -> Result<Self> {
        if mount_info.device.is_empty() {
            return Err(anyhow!("a tmpfs direct volume has no name"));
        }
        let base = Storage {
            driver: DRIVER_EPHEMERAL_TYPE.to_string(),
            source: "tmpfs".to_string(),
            fs_type: "tmpfs".to_string(),
            options: mount_info.options.clone(),
            // It outlives the containers: one that restarts finds what it
            // wrote, as it would in an emptyDir.
            shared: true,
            ..Default::default()
        };
        let id = format!("{KATA_EPHEMERAL_VOLUME_TYPE}:{}", mount_info.device);
        let (storages, mount) = shared_mount(base, &id, m, mount_info)?;
        Ok(Self { storages, mount })
    }
}

#[async_trait]
impl Volume for GuestTmpfsVolume {
    fn get_volume_mount(&self) -> Result<Vec<oci::Mount>> {
        Ok(vec![self.mount.clone()])
    }

    fn get_storage(&self) -> Result<Vec<Storage>> {
        Ok(self.storages.clone())
    }

    fn get_device_id(&self) -> Result<Option<String>> {
        Ok(None)
    }

    async fn cleanup(&self, _device_manager: &RwLock<DeviceManager>) -> Result<()> {
        Ok(())
    }
}

fn nfs_storage(mount_info: &DirectVolumeMountInfo) -> Result<Storage> {
    if mount_info.device.is_empty() {
        return Err(anyhow!("an nfs direct volume names no export"));
    }
    Ok(Storage {
        driver: DRIVER_NFS_TYPE.to_string(),
        source: mount_info.device.clone(),
        fs_type: mount_info.fs_type.clone(),
        options: mount_info.options.clone(),
        // The sandbox's: see sandbox_exports.
        shared: true,
        fs_group: fs_group(mount_info)?,
        mount_point: shared_mount_point(&nfs_volume_id(mount_info)),
        ..Default::default()
    })
}

fn nfs_volume_id(mount_info: &DirectVolumeMountInfo) -> String {
    format!("{KATA_NFS_VOLUME_TYPE}:{}", mount_info.device)
}

/// The annotation containerd gives a sandbox's spec the pod's uid in.
const SANDBOX_UID_ANNOTATION: &str = "io.kubernetes.cri.sandbox-uid";

/// What in the metadata of a sandbox's registration is for the guest's TLS
/// client: `tls.ca`, `tls.cert` and `tls.key`, each in PEM.
const TLS_METADATA_PREFIX: &str = "tls.";

/// The exports to mount as the sandbox is created.
///
/// Whoever runs the pod registers them under `/sandbox/<uid of the pod>`:
/// the `options` of that registration are the paths of nfs volumes
/// registered as containers will mount them. If its `metadata` has a client
/// certificate, the guest presents it to the servers of exports mounted with
/// `xprtsec=mtls`.
pub fn sandbox_exports<S: std::hash::BuildHasher>(
    annotations: &HashMap<String, String, S>,
) -> Result<Vec<Storage>> {
    let Some(uid) = annotations
        .get(SANDBOX_UID_ANNOTATION)
        .filter(|uid| !uid.is_empty())
    else {
        return Ok(vec![]);
    };
    let path = format!("/sandbox/{uid}");
    if get_direct_volume_path(&path).is_err() {
        return Ok(vec![]);
    }
    let registered =
        volume_mount_info(&path).with_context(|| format!("read the registration {path}"))?;
    let mut tls: Vec<String> = registered
        .metadata
        .iter()
        .filter(|(key, _)| key.starts_with(TLS_METADATA_PREFIX))
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    tls.sort();
    let mut storages: Vec<Storage> = vec![];
    for volume in &registered.options {
        let mount_info =
            volume_mount_info(volume).with_context(|| format!("read the registration {volume}"))?;
        if mount_info.volume_type != KATA_NFS_VOLUME_TYPE {
            return Err(anyhow!("{volume} is not an nfs volume"));
        }
        let mut storage = nfs_storage(&mount_info)?;
        storage.driver_options = tls.clone();
        if !storages
            .iter()
            .any(|s| s.mount_point == storage.mount_point)
        {
            storages.push(storage);
        }
    }
    Ok(storages)
}

/// An NFS export the guest mounts, shared by the containers of the pod.
pub(crate) struct GuestNfsVolume {
    storages: Vec<Storage>,
    mount: oci::Mount,
}

impl GuestNfsVolume {
    pub(crate) fn new(m: &oci::Mount, mount_info: &DirectVolumeMountInfo) -> Result<Self> {
        let base = nfs_storage(mount_info)?;
        let (storages, mount) = shared_mount(base, &nfs_volume_id(mount_info), m, mount_info)?;
        Ok(Self { storages, mount })
    }
}

#[async_trait]
impl Volume for GuestNfsVolume {
    fn get_volume_mount(&self) -> Result<Vec<oci::Mount>> {
        Ok(vec![self.mount.clone()])
    }

    fn get_storage(&self) -> Result<Vec<Storage>> {
        Ok(self.storages.clone())
    }

    fn get_device_id(&self) -> Result<Option<String>> {
        Ok(None)
    }

    async fn cleanup(&self, _device_manager: &RwLock<DeviceManager>) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn info(metadata: &[(&str, &str)]) -> DirectVolumeMountInfo {
        DirectVolumeMountInfo {
            volume_type: "tmpfs".to_string(),
            device: "vol-1".to_string(),
            fs_type: "tmpfs".to_string(),
            metadata: metadata
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<HashMap<_, _>>(),
            options: vec!["size=65536".to_string(), "mode=0777".to_string()],
        }
    }

    fn mount(options: &[&str]) -> oci::Mount {
        let mut m = oci::Mount::default();
        m.set_destination(PathBuf::from("/data"));
        m.set_typ(Some("bind".to_string()));
        m.set_source(Some(PathBuf::from("/run/zun/x")));
        m.set_options(Some(options.iter().map(|o| o.to_string()).collect()));
        m
    }

    #[test]
    fn test_containers_agree_on_the_mount_point() {
        let a = GuestTmpfsVolume::new(&mount(&["rbind", "rw"]), &info(&[])).unwrap();
        let b = GuestTmpfsVolume::new(&mount(&["rbind", "ro"]), &info(&[])).unwrap();
        assert_eq!(a.storages.len(), 1);
        assert!(a.storages[0] == b.storages[0]);
        assert!(a.storages[0].shared);
        assert_eq!(a.storages[0].options, vec!["size=65536", "mode=0777"]);
        // Only the container's own bind is read-only.
        assert_eq!(
            b.mount.options().clone().unwrap(),
            vec!["rbind".to_string(), "ro".to_string()]
        );
        assert_eq!(a.mount.source(), b.mount.source());
    }

    #[test]
    fn test_set_sub_path() {
        let mut i = info(&[(METADATA_SHARED_IN_POD, "true")]);
        set_sub_path(&mut i, "day=1/x".to_string()).unwrap();
        let v = GuestTmpfsVolume::new(&mount(&[]), &i).unwrap();
        assert_eq!(v.storages[1].driver_options, vec!["sub_path=day=1/x"]);

        // Only one of the two can be meant.
        assert!(set_sub_path(&mut i, "y".to_string()).is_err());
        // Such a volume is mounted by each container for itself, as a whole.
        assert!(set_sub_path(&mut info(&[]), "y".to_string()).is_err());
    }

    #[test]
    fn test_sub_path_is_pinned_per_container() {
        let i = info(&[("subPath", "a/b")]);
        let a = GuestTmpfsVolume::new(&mount(&["ro"]), &i).unwrap();
        let b = GuestTmpfsVolume::new(&mount(&["ro"]), &i).unwrap();
        assert_eq!(a.storages.len(), 2);
        assert_eq!(a.storages[1].source, a.storages[0].mount_point);
        assert_eq!(a.storages[1].driver_options, vec!["sub_path=a/b"]);
        assert_eq!(
            a.mount.source().clone().unwrap(),
            PathBuf::from(&a.storages[1].mount_point)
        );
        assert_ne!(a.storages[1].mount_point, b.storages[1].mount_point);
        assert!(a
            .mount
            .options()
            .clone()
            .unwrap()
            .contains(&"bind".to_string()));
    }

    #[test]
    fn test_check_and_grow() {
        let asked = |fs_type: &str, options: &[&str]| {
            let base = Storage {
                fs_type: fs_type.to_string(),
                options: options.iter().map(|o| o.to_string()).collect(),
                ..Default::default()
            };
            let (storages, _) = shared_mount(base, "vol-1", &mount(&["ro"]), &info(&[])).unwrap();
            storages[0]
                .driver_options
                .iter()
                .any(|o| o == KATA_BLOCK_VOLUME_CHECK_AND_GROW_FS)
        };
        assert!(asked("ext4", &["noatime"]));
        assert!(!asked("ext4", &["ro"]));
        assert!(!asked("xfs", &[]));
    }

    #[test]
    fn test_fs_group() {
        assert!(fs_group(&info(&[])).unwrap().is_none());
        assert!(fs_group(&info(&[("fsGroup", "x")])).is_err());
        let g = fs_group(&info(&[("fsGroup", "2000")])).unwrap().unwrap();
        assert_eq!(g.group_id, 2000);
        assert!(g.group_change_policy == FSGroupChangePolicy::Always);
        let g = fs_group(&info(&[
            ("fsGroup", "2000"),
            ("fsGroupChangePolicy", "OnRootMismatch"),
        ]))
        .unwrap()
        .unwrap();
        assert!(g.group_change_policy == FSGroupChangePolicy::OnRootMismatch);
    }

    #[test]
    fn test_shared_in_pod() {
        assert!(!is_shared_in_pod(&info(&[])));
        assert!(!is_shared_in_pod(&info(&[("sharedInPod", "false")])));
        assert!(is_shared_in_pod(&info(&[("sharedInPod", "true")])));
    }

    #[test]
    fn test_nfs_volume() {
        let info = DirectVolumeMountInfo {
            volume_type: "nfs".to_string(),
            device: "192.0.2.1:/export".to_string(),
            fs_type: "nfs4".to_string(),
            options: vec!["addr=192.0.2.1".to_string()],
            metadata: HashMap::from([
                ("subPath".to_string(), "a/b".to_string()),
                ("fsGroup".to_string(), "1000".to_string()),
            ]),
        };
        let volume = GuestNfsVolume::new(&mount(&["ro"]), &info).unwrap();
        assert_eq!(volume.storages.len(), 2);
        let base = &volume.storages[0];
        assert_eq!(base.driver, "nfs");
        assert_eq!(base.source, "192.0.2.1:/export");
        assert!(base.shared);
        assert_eq!(base.fs_group.as_ref().unwrap().group_id, 1000);
        // What is mounted with the sandbox is what the containers bind from.
        assert_eq!(nfs_storage(&info).unwrap().mount_point, base.mount_point);
        assert_eq!(volume.storages[1].source, base.mount_point);
        // Read-only for this container is no matter of the export's mount.
        assert!(!base.options.contains(&"ro".to_string()));

        let nameless = DirectVolumeMountInfo::default();
        assert!(GuestNfsVolume::new(&mount(&[]), &nameless).is_err());
    }

    #[test]
    fn test_sandbox_without_exports() {
        assert!(sandbox_exports(&HashMap::<String, String>::new())
            .unwrap()
            .is_empty());
        let unregistered = HashMap::from([(
            SANDBOX_UID_ANNOTATION.to_string(),
            "no-such-pod".to_string(),
        )]);
        assert!(sandbox_exports(&unregistered).unwrap().is_empty());
    }
}
