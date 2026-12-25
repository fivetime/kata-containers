// Copyright (c) 2023 Alibaba Cloud
// Copyright (c) 2023 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use hypervisor::{
    device::{
        device_manager::{do_handle_device, get_block_device_info, DeviceManager},
        DeviceConfig,
    },
    serial_of_by_id_path, BlockConfigModern, BlockDeviceAio, BlockIoLimits,
};
use kata_types::mount::DirectVolumeMountInfo;
use nix::sys::{stat, stat::SFlag};
use oci_spec::runtime as oci;
use tokio::sync::RwLock;

use crate::volume::{
    direct_volumes::{guest_volume, KATA_DIRECT_VOLUME_TYPE},
    utils::{handle_block_volume, is_block_device_readonly},
    Volume,
};

#[derive(Clone)]
pub(crate) struct RawblockVolume {
    storages: Vec<agent::Storage>,
    mount: oci::Mount,
    device_id: String,
}

/// RawblockVolume for raw block volume
impl RawblockVolume {
    pub(crate) async fn new(
        d: &RwLock<DeviceManager>,
        m: &oci::Mount,
        mount_info: &DirectVolumeMountInfo,
        read_only: bool,
        sid: &str,
    ) -> Result<Self> {
        let blkdev_info = get_block_device_info(d).await;

        // check volume type
        if mount_info.volume_type != KATA_DIRECT_VOLUME_TYPE {
            return Err(anyhow!(
                "volume type {:?} is invalid",
                mount_info.volume_type
            ));
        }

        // Front-end QoS of the volume (openstack-nova-kata ADR-051): refused
        // before the device is looked at when a key or value is not understood.
        let io_limits = BlockIoLimits::from_volume_metadata(&mount_info.metadata)?;

        let fstat = stat::stat(mount_info.device.as_str())
            .with_context(|| format!("stat volume device file: {}", mount_info.device.clone()))?;
        if SFlag::from_bits_truncate(fstat.st_mode) != SFlag::S_IFREG
            && SFlag::from_bits_truncate(fstat.st_mode) != SFlag::S_IFBLK
        {
            return Err(anyhow!(
                "invalid volume device {:?} for volume type {:?}",
                mount_info.device,
                mount_info.volume_type
            ));
        }

        // Shared, the device is plugged and mounted once for the pod, with the access the
        // registration gives; whether this container may write is a matter of its own bind.
        let shared_in_pod = guest_volume::is_shared_in_pod(mount_info);
        let read_only = if shared_in_pod {
            mount_info.options.iter().any(|o| o == "ro")
        } else {
            read_only
        };

        // For a real block device, honor its host read-only flag (BLKROGET) in
        // addition to the mount-derived intent, so a device marked read-only on
        // the host is exposed read-only to the guest. (Not applicable to
        // regular-file backed images.)
        let read_only = read_only
            || (SFlag::from_bits_truncate(fstat.st_mode) == SFlag::S_IFBLK
                && is_block_device_readonly(mount_info.device.as_str()).unwrap_or_else(|e| {
                    warn!(
                        sl!(),
                        "could not query block device read-only flag for {}: {:?}",
                        mount_info.device,
                        e
                    );
                    false
                }));

        let block_config = BlockConfigModern {
            path_on_host: mount_info.device.clone(),
            major: stat::major(fstat.st_rdev) as i64,
            minor: stat::minor(fstat.st_rdev) as i64,
            is_readonly: read_only,
            driver_option: blkdev_info.block_device_driver,
            blkdev_aio: BlockDeviceAio::new(&blkdev_info.block_device_aio),
            num_queues: blkdev_info.num_queues,
            queue_size: blkdev_info.queue_size,
            logical_sector_size: blkdev_info.block_device_logical_sector_size,
            physical_sector_size: blkdev_info.block_device_physical_sector_size,
            io_limits,
            serial_override: serial_of_by_id_path(&m.destination().to_string_lossy()),
            ..Default::default()
        };

        // create and insert block device into Kata VM
        let device_info = do_handle_device(d, &DeviceConfig::BlockCfgModern(block_config.clone()))
            .await
            .context("do handle device failed.")?;

        let (mut storage, mut mount, device_id) = handle_block_volume(
            device_info,
            m,
            read_only,
            sid,
            &mount_info.fs_type,
            Some(&mount_info.options),
        )
        .await
        .context("do handle block volume failed")?;

        let mut storages = vec![];
        if shared_in_pod {
            storage.fs_type = mount_info.fs_type.clone();
            let source = storage.source.clone();
            (storages, mount) = guest_volume::shared_mount(storage, &source, m, mount_info)?;
        } else {
            storage.fs_group = guest_volume::fs_group(mount_info)?;
            storages.push(storage);
        }

        Ok(Self {
            storages,
            mount,
            device_id,
        })
    }
}

#[async_trait]
impl Volume for RawblockVolume {
    fn get_volume_mount(&self) -> Result<Vec<oci::Mount>> {
        Ok(vec![self.mount.clone()])
    }

    fn get_storage(&self) -> Result<Vec<agent::Storage>> {
        Ok(self.storages.clone())
    }

    async fn cleanup(&self, device_manager: &RwLock<DeviceManager>) -> Result<()> {
        device_manager
            .write()
            .await
            .try_remove_device(&self.device_id)
            .await
    }

    fn get_device_id(&self) -> Result<Option<String>> {
        Ok(Some(self.device_id.clone()))
    }
}
