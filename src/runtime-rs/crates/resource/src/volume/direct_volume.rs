// Copyright (c) 2023 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use hypervisor::device::device_manager::DeviceManager;
use kata_sys_util::mount::{get_mount_options, get_mount_path, get_mount_type};
use kata_types::mount::DirectVolumeMountInfo;
use nix::sys::{stat, stat::SFlag};
use oci_spec::runtime as oci;
use tokio::sync::RwLock;

use crate::volume::{
    direct_volumes::{
        get_direct_volume_path, guest_volume, kubelet_sub_path::KubeletSubPath, rawblock_volume,
        spdk_volume, vfio_volume, volume_mount_info, KATA_DIRECT_VOLUME_TYPE, KATA_NFS_VOLUME_TYPE,
        KATA_SPDK_VOLUME_TYPE, KATA_SPOOL_VOLUME_TYPE, KATA_TMPFS_VOLUME_TYPE,
        KATA_VFIO_VOLUME_TYPE,
    },
    utils::KATA_MOUNT_BIND_TYPE,
    Volume,
};

enum DirectVolumeType {
    RawBlock,
    Spdk,
    Vfio,
    Tmpfs,
    Nfs,
}

fn to_volume_type(volume_type: &str) -> DirectVolumeType {
    match volume_type {
        KATA_SPDK_VOLUME_TYPE | KATA_SPOOL_VOLUME_TYPE => DirectVolumeType::Spdk,
        KATA_VFIO_VOLUME_TYPE => DirectVolumeType::Vfio,
        KATA_TMPFS_VOLUME_TYPE => DirectVolumeType::Tmpfs,
        KATA_NFS_VOLUME_TYPE => DirectVolumeType::Nfs,
        _ => DirectVolumeType::RawBlock,
    }
}

pub(crate) async fn handle_direct_volume(
    d: &RwLock<DeviceManager>,
    m: &oci::Mount,
    read_only: bool,
    sid: &str,
) -> Result<Option<Arc<dyn Volume>>> {
    // In the direct volume scenario, we check if the source of a mount is in the
    // /run/kata-containers/shared/direct-volumes/SID path by iterating over all the mounts.
    // If the source is not in the path with error kind *NotFound*, we ignore the error
    // and we treat it as block volume with oci Mount.type *bind*. Just fill in the block
    // volume info in the DirectVolumeMountInfo
    let source = get_mount_path(m.source());
    let sub_path = KubeletSubPath::parse(&source);
    let volume_path = sub_path.as_ref().map_or(&source, |s| &s.volume_path);
    let mut mount_info: DirectVolumeMountInfo = match volume_mount_info(volume_path) {
        Ok(mount_info) => mount_info,
        Err(e) => {
            // First, We need filter the non-io::ErrorKind.
            if !e.is::<std::io::ErrorKind>() {
                return Err(anyhow!(format!(
                    "unexpected error occurs when parse mount info for {:?}, with error {:?}",
                    m.source(),
                    e.to_string()
                )));
            }

            // Second, we need filter non-NotFound error.
            // Safe to unwrap here, as the error is of type std::io::ErrorKind.
            let error_kind = e.downcast_ref::<std::io::ErrorKind>().unwrap();
            if *error_kind != std::io::ErrorKind::NotFound {
                return Err(anyhow!(format!(
                    "failed to parse volume mount info for {:?}, with error {:?}",
                    m.source(),
                    e.to_string()
                )));
            }

            // Third, if the case is *NotFound* , we just return Ok(None).
            return Ok(None);
        }
    };

    if let Some(sub_path) = sub_path {
        let sub_path = sub_path.resolve(&source).context("sub path of a volume")?;
        guest_volume::set_sub_path(&mut mount_info, sub_path)
            .with_context(|| format!("sub path mount {source}"))?;
    }

    let direct_volume: Arc<dyn Volume> = match to_volume_type(mount_info.volume_type.as_str()) {
        DirectVolumeType::RawBlock => Arc::new(
            rawblock_volume::RawblockVolume::new(d, m, &mount_info, read_only, sid)
                .await
                .with_context(|| format!("new sid {:?} rawblock volume {:?}", sid, m))?,
        ),
        DirectVolumeType::Spdk => Arc::new(
            spdk_volume::SPDKVolume::new(d, m, &mount_info, read_only, sid)
                .await
                .with_context(|| format!("create spdk volume {m:?}"))?,
        ),
        DirectVolumeType::Vfio => Arc::new(
            vfio_volume::VfioVolume::new(d, m, &mount_info, read_only, sid)
                .await
                .with_context(|| format!("new vfio volume {m:?}"))?,
        ),
        DirectVolumeType::Tmpfs => Arc::new(
            guest_volume::GuestTmpfsVolume::new(m, &mount_info)
                .with_context(|| format!("new guest tmpfs volume {m:?}"))?,
        ),
        DirectVolumeType::Nfs => Arc::new(
            guest_volume::GuestNfsVolume::new(m, &mount_info)
                .with_context(|| format!("new guest nfs volume {m:?}"))?,
        ),
    };

    Ok(Some(direct_volume))
}

/// Nova Kata (ADR-064): the disks (path on the host, read-only) of a
/// container whose VM arrives with its devices: its root and its raw block
/// volumes, by the rules that attach them to a VM that boots here.
pub fn host_disks(
    rootfs_mounts: &[kata_types::mount::Mount],
    spec: &oci::Spec,
) -> Result<Vec<(String, bool)>> {
    let mut disks = vec![];
    for mount in rootfs_mounts {
        if let Some((_, root)) = crate::rootfs::block_rootfs::is_block_rootfs(mount) {
            disks.push((root.source, false));
        }
    }
    for m in spec.mounts().iter().flatten() {
        if get_mount_type(m) != KATA_DIRECT_VOLUME_TYPE {
            continue;
        }
        let info = volume_mount_info(&get_mount_path(m.source()))
            .with_context(|| format!("read the volume of {:?}", m.destination()))?;
        let read_only = get_mount_options(m.options()).iter().any(|o| o == "ro")
            || (stat::stat(info.device.as_str())
                .is_ok_and(|s| SFlag::from_bits_truncate(s.st_mode) == SFlag::S_IFBLK)
                && crate::volume::utils::is_block_device_readonly(&info.device).unwrap_or(false));
        disks.push((info.device, read_only));
    }
    Ok(disks)
}

pub(crate) fn is_direct_volume(m: &oci::Mount) -> Result<bool> {
    let mnt_type = get_mount_type(m);
    let mount_type = mnt_type.as_str();

    // Filter the non-bind volume and non-direct-vol volume
    let vol_types = [
        KATA_MOUNT_BIND_TYPE,
        KATA_DIRECT_VOLUME_TYPE,
        KATA_VFIO_VOLUME_TYPE,
        KATA_SPDK_VOLUME_TYPE,
        KATA_SPOOL_VOLUME_TYPE,
    ];
    if !vol_types.contains(&mount_type) {
        return Ok(false);
    }

    let source = get_mount_path(m.source());
    let volume_path = KubeletSubPath::parse(&source).map_or(source, |s| s.volume_path);
    match get_direct_volume_path(&volume_path) {
        Ok(directvol_path) => {
            let fstat = stat::stat(directvol_path.as_str())
                .context(format!("stat mount source {directvol_path} failed."))?;
            Ok(SFlag::from_bits_truncate(fstat.st_mode) == SFlag::S_IFDIR)
        }
        Err(_) => Ok(false),
    }
}
