// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
// Copyright (c) 2022 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0

use super::inner::CloudHypervisorInner;
use crate::device::pci_path::PciPath;
use crate::device::DeviceType;
use crate::utils::{block_size_on_host, open_named_tuntap};
use crate::utils::{check_unix_socket_path_len, link_rootless_vmm_socket};
use crate::vfio_device::{VfioDeviceModern, VfioDeviceType};
use crate::virtio_blk_modern::BlockSourceFormat;
use crate::HybridVsockDevice;
use crate::NetworkConfig;
use crate::NetworkDevice;
use crate::ProtectionDeviceConfig;
use crate::ShareFsConfig;
use crate::ShareFsDevice;
use crate::VmmState;
use crate::{BlockConfigModern, BlockDeviceModern};
use anyhow::{anyhow, ensure, Context, Result};
use ch_config::ch_api::cloud_hypervisor_vm_device_add;
use ch_config::ch_api::cloud_hypervisor_vm_info;
use ch_config::ch_api::{
    cloud_hypervisor_vm_blockdev_add, cloud_hypervisor_vm_device_remove,
    cloud_hypervisor_vm_fs_add, cloud_hypervisor_vm_netdev_add,
    cloud_hypervisor_vm_netdev_add_with_fds, cloud_hypervisor_vm_resize_disk,
    cloud_hypervisor_vm_vsock_add, PciDeviceInfo, VmRemoveDeviceData, VmResizeDiskData,
};
use ch_config::convert::{DEFAULT_DISK_QUEUES, DEFAULT_DISK_QUEUE_SIZE, DEFAULT_NUM_PCI_SEGMENTS};
use ch_config::DiskConfig;
use ch_config::ImageType;
use ch_config::{
    net_util::MacAddr, DeviceConfig, FsConfig, NetConfig, ProtectionDevConfig, VsockConfig,
};
use kata_sys_util::netns::NetnsGuard;
use kata_types::config::hypervisor::RateLimiterConfig;
use kata_types::rootless::is_rootless;
use kata_types::vmdk::{validate_vmdk_layout, VmdkConfig};

use safe_path::scoped_join;
use std::convert::TryFrom;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::fd::AsRawFd;
use std::os::fd::IntoRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use virtio_bindings::bindings::virtio_blk::VIRTIO_BLK_ID_BYTES;

const VIRTIO_FS: &str = "virtio-fs";

// The VMM reads the volume before it answers that the disk was added.
const BLOCK_PLUG_TIMEOUT: Duration = Duration::from_secs(60);
// For the answer to a query, and for the guest to release a disk.
const BLOCK_CLEAR_TIMEOUT: Duration = Duration::from_secs(10);

/// The VMM's name of the one disk the VM has at `path`.
fn disk_at(info: &ch_config::VmInfo, path: &str) -> Result<Option<String>> {
    let disks: Vec<_> = info
        .config
        .disks
        .iter()
        .flatten()
        .filter(|disk| disk.path.as_deref() == Some(Path::new(path)))
        .collect();
    match disks.as_slice() {
        [] => Ok(None),
        [disk] => match &disk.id {
            Some(id) => Ok(Some(id.clone())),
            None => Err(anyhow!("the VMM has no name for {path}")),
        },
        _ => Err(anyhow!("the VM has {} disks at {path}", disks.len())),
    }
}

// Nova Kata (ADR-044): the key of a network device in `device_ids`, where
// block and VFIO devices are kept by their device id.
fn network_device_key(host_dev_name: &str) -> String {
    format!("network-{host_dev_name}")
}

impl CloudHypervisorInner {
    pub(crate) async fn add_device(&mut self, device: DeviceType) -> Result<DeviceType> {
        if let DeviceType::Network(net) = &device {
            ensure!(
                (1..=self.network_queue_limit()).contains(&net.config.queue_num),
                "network queue pairs must be normalized before attaching {}",
                net.config.host_dev_name
            );
        }
        // Nova Kata (ADR-052): a VM that arrived by a live migration has
        // its disks with it. One of them is not added again, nor given a
        // new place in the VMM's tree: it is bound to the VMM's own.
        if self.incoming.is_some() && self.state == VmmState::VmRunning {
            if let DeviceType::BlockModern(block) = &device {
                if self.bind_received_disk(block).await? {
                    return Ok(device);
                }
            }
        }
        // Nova Kata (ADR-064). Before the VMM runs its launch does this.
        self.admit(&device).await?;

        if self.state != VmmState::VmRunning {
            // If the VM is not running, add the device to the pending list to
            // be handled later.
            //
            // Note that:
            //
            // - ShareFs (virtiofsd) is only needed in a non-DM scenario
            //   for the container rootfs.
            //
            // - A DeviceType::BlockModern requested before the VM is running
            //   has to be cold-plugged, meaning it is turned into an entry of
            //   VmConfig.disks (see 'convert.rs'). This is required for devices
            //   the guest needs early on in its boot, such as the initdata
            //   image. Container rootfs block devices are unaffected as they
            //   are added *after* the VM has started and hence hot-plugged.
            //
            // - The VM rootfs is handled without waiting for calls to this
            //   method as the file in question (image= or initrd=) is available
            //   from HypervisorConfig.BootInfo.{image,initrd}
            //   (see 'convert.rs').
            //
            // - Network details need to be saved for later application.
            //
            match device {
                DeviceType::ShareFs(_) => self.pending_devices.insert(0, device.clone()),
                DeviceType::Network(_) => self.pending_devices.insert(0, device.clone()),
                DeviceType::VfioModern(_) => self.pending_devices.insert(0, device.clone()),
                DeviceType::Protection(_) => self.pending_devices.insert(0, device.clone()),
                DeviceType::BlockModern(_) => self.pending_devices.insert(0, device.clone()),
                _ => {
                    debug!(
                        sl!(),
                        "ignoring early add device request for device: {:?}", device
                    );
                }
            }

            return Ok(device);
        }

        self.handle_add_device(device).await
    }

    async fn handle_add_device(&mut self, device: DeviceType) -> Result<DeviceType> {
        match device {
            DeviceType::ShareFs(sharefs) => self.handle_share_fs_device(sharefs).await,
            DeviceType::HybridVsock(hvsock) => self.handle_hvsock_device(hvsock).await,
            DeviceType::BlockModern(block) => self.handle_block_device(block).await,
            DeviceType::VfioModern(vfiodev) => self.handle_vfio_device(vfiodev).await,
            DeviceType::Network(netdev) => self.handle_network_device(netdev).await,
            _ => Err(anyhow!("unhandled device: {:?}", device)),
        }
    }

    /// Add the device that were requested to be added before the VMM was
    /// started.
    #[allow(dead_code)]
    pub(crate) async fn handle_pending_devices_after_boot(&mut self) -> Result<()> {
        if self.state != VmmState::VmRunning {
            return Err(anyhow!(
                "cannot handle pending devices with VMM state {:?}",
                self.state
            ));
        }

        while let Some(dev) = self.pending_devices.pop() {
            self.add_device(dev).await.context("add_device")?;
        }

        Ok(())
    }

    pub(crate) async fn remove_device(&mut self, device: DeviceType) -> Result<()> {
        match device {
            DeviceType::VfioModern(vfiodev) => {
                let device_id = vfiodev.lock().await.device_id.clone();
                self.inner_remove_device(&device_id).await
            }
            DeviceType::BlockModern(blockdev) => {
                let (device_id, path) = {
                    let device = blockdev.lock().await;
                    (device.device_id.clone(), device.config.path_on_host.clone())
                };
                self.inner_remove_device(device_id.as_str()).await?;
                match &self.vmm_tree {
                    Some(tree) => tree.remove_disk(&path),
                    None => Ok(()),
                }
            }
            _ => Ok(()),
        }
    }

    pub(crate) async fn update_device(&mut self, device: DeviceType) -> Result<()> {
        if let DeviceType::BlockModern(block) = &device {
            // The one thing that can change under a plugged block device is
            // its size.
            let (device_id, path) = {
                let block = block.lock().await;
                (block.device_id.clone(), block.config.path_on_host.clone())
            };
            let id = self
                .device_ids
                .get(&device_id)
                .ok_or_else(|| anyhow!("{path} is not plugged; cannot resize it"))?
                .clone();
            let desired_size = block_size_on_host(&path)?;
            cloud_hypervisor_vm_resize_disk(
                &self.api_socket,
                VmResizeDiskData { id, desired_size },
            )
            .await
            .with_context(|| format!("resize {path} to {desired_size} bytes"))?;
        }

        Ok(())
    }

    async fn handle_share_fs_device(&mut self, sharefs: ShareFsDevice) -> Result<DeviceType> {
        let device: ShareFsDevice = sharefs.clone();
        if device.config.fs_type != VIRTIO_FS {
            return Err(anyhow!(
                "cannot handle share fs type: {:?}",
                device.config.fs_type
            ));
        }

        let num_queues = device.config.queue_num as usize;
        let queue_size = u16::try_from(device.config.queue_size)?;

        let socket_path = if device.config.sock_path.starts_with('/') {
            PathBuf::from(device.config.sock_path)
        } else {
            scoped_join(&self.vm_path, device.config.sock_path)?
        };

        let fs_config = FsConfig {
            tag: device.config.mount_tag,
            socket: socket_path,
            num_queues,
            queue_size,
            pci_segment: DEFAULT_NUM_PCI_SEGMENTS,

            ..Default::default()
        };

        let response = cloud_hypervisor_vm_fs_add(&self.api_socket, fs_config).await?;

        if let Some(detail) = response {
            debug!(sl!(), "fs add response: {:?}", detail);
        }

        Ok(DeviceType::ShareFs(sharefs))
    }

    async fn handle_vfio_device(
        &mut self,
        device: Arc<Mutex<VfioDeviceModern>>,
    ) -> Result<DeviceType> {
        let (device_id, sysfsdev) = {
            let vfio = device.lock().await;
            if vfio.device.device_type != VfioDeviceType::Normal {
                return Err(anyhow!(
                    "cloud-hypervisor does not support such vfio devices"
                ));
            }
            (
                vfio.device_id.clone(),
                vfio.device.primary.sysfs_path.clone(),
            )
        };

        let device_config = DeviceConfig {
            path: sysfsdev,
            iommu: false.into(),
            ..Default::default()
        };

        let response = cloud_hypervisor_vm_device_add(&self.api_socket, device_config).await?;

        if let Some(detail) = response {
            debug!(sl!(), "VFIO add response: {:?}", detail);

            // Store the cloud-hypervisor device id to be used later for remving the device
            let dev_info: PciDeviceInfo =
                serde_json::from_str(detail.as_str()).map_err(|e| anyhow!(e))?;
            self.device_ids.insert(device_id, dev_info.id);

            // Update PCI path for the vfio host device. It is safe to directly access the slice element
            // here as we have already checked if it exists.
            // Todo: Handle vfio-ap mediated devices - return error for them.
            device.lock().await.config.guest_pci_path =
                Some(Self::clh_pci_info_to_path(&dev_info.bdf)?);
        }

        Ok(DeviceType::VfioModern(device))
    }

    /// Nova Kata (ADR-052): whether the VM received has a disk at the
    /// device's path. It then is the device: the VMM's name of it removes
    /// or grows it, and its PCI address is what the guest's agent knows it
    /// by. More than one disk at the path, or one of another mode, is
    /// refused, and so is a disk the VM should have arrived with and did not.
    async fn bind_received_disk(&mut self, device: &Arc<Mutex<BlockDeviceModern>>) -> Result<bool> {
        let (device_id, path, readonly) = {
            let device = device.lock().await;
            (
                device.device_id.clone(),
                device.config.path_on_host.clone(),
                device.config.is_readonly,
            )
        };
        if self.device_ids.contains_key(&device_id) {
            return Ok(false);
        }
        let info = cloud_hypervisor_vm_info(&self.api_socket)
            .await
            .context("read the disks of the VM received")?;
        let (id, bdf) =
            match super::migration::received_disk(&info, &path, readonly, &self.device_ids)? {
                Some(found) => found,
                None => {
                    super::migration::refuse_missing_disk(&self.awaited_disks, &path)?;
                    return Ok(false);
                }
            };
        let pci_path = Self::clh_pci_info_to_path(bdf.as_str())?;
        info!(
            sl!(),
            "{} is the disk {} the VM arrived with, at {}", path, id, bdf
        );
        self.device_ids.insert(device_id, id);
        self.awaited_disks.remove(&path);
        device.lock().await.config.pci_path = Some(pci_path);
        Ok(true)
    }

    async fn inner_remove_device(&mut self, device_id: &str) -> Result<()> {
        let clh_device_id = self.device_ids.get(device_id);

        if clh_device_id.is_none() {
            return Err(anyhow!(
                "Device id for cloud-hypervisor not found while removing device"
            ));
        }

        let clh_device_id = clh_device_id.unwrap();
        let rm_data = VmRemoveDeviceData {
            id: clh_device_id.clone(),
        };

        let response = cloud_hypervisor_vm_device_remove(&self.api_socket, rm_data).await?;

        if let Some(detail) = response {
            debug!(sl!(), "device remove response: {:?}", detail);
        }

        Ok(())
    }

    // Various cloud-hypervisor APIs report a PCI address in "BB:DD.F"
    // form within the PciDeviceInfo struct.
    // eg "0000:00:DD.F"
    pub(super) fn clh_pci_info_to_path(bdf: &str) -> Result<PciPath> {
        let tokens: Vec<&str> = bdf.split(':').collect();
        if tokens.len() != 3 || tokens[0] != "0000" || tokens[1] != "00" {
            return Err(anyhow!(
                "Unexpected PCI address {:?} for clh device add",
                bdf
            ));
        }

        let toks: Vec<&str> = tokens[2].split('.').collect();
        if toks.len() != 2 || toks[1] != "0" || toks[0].len() != 2 {
            return Err(anyhow!(
                "Unexpected PCI address {:?} for clh device add",
                bdf
            ));
        }

        PciPath::try_from(toks[0])
    }

    async fn handle_hvsock_device(&mut self, device: HybridVsockDevice) -> Result<DeviceType> {
        let hvsock_config = device.config.clone();

        let vsock_config = VsockConfig {
            cid: hvsock_config.guest_cid,
            socket: hvsock_config.uds_path.into(),
            ..Default::default()
        };

        let response = cloud_hypervisor_vm_vsock_add(&self.api_socket, vsock_config).await?;

        if let Some(detail) = response {
            debug!(sl!(), "hvsock add response: {:?}", detail);
        }

        Ok(DeviceType::HybridVsock(device))
    }

    fn make_disk_config(&self, config: &BlockConfigModern) -> Result<DiskConfig> {
        let mut disk_config = DiskConfig::try_from(config.clone())?;

        disk_config.direct = config
            .is_direct
            .unwrap_or(self.config.blockdev_info.block_device_cache_direct);

        disk_config.rate_limiter_config = disk_rate_limiter(&self.config.blockdev_info, config)?;

        Ok(disk_config)
    }

    pub(crate) fn is_vm_boot_file(&self, path: &str) -> bool {
        let boot_info = &self.config.boot_info;

        (!boot_info.image.is_empty() && path == boot_info.image)
            || (!boot_info.initrd.is_empty() && path == boot_info.initrd)
    }

    async fn handle_block_device(
        &mut self,
        device: Arc<Mutex<BlockDeviceModern>>,
    ) -> Result<DeviceType> {
        // Build the cloud-hypervisor DiskConfig from a snapshot of the device config.
        let (device_id, config) = {
            let dev = device.lock().await;
            (dev.device_id.clone(), dev.config.clone())
        };

        let disk_config = self.make_disk_config(&config)?;

        let added = tokio::time::timeout(
            BLOCK_PLUG_TIMEOUT,
            cloud_hypervisor_vm_blockdev_add(&self.api_socket, disk_config),
        )
        .await;
        let response = match added {
            Ok(Ok(response)) => response,
            Err(_) => {
                // The VMM may add it yet: its file stays in the tree.
                self.unanswered_disks
                    .insert(config.path_on_host.clone(), None);
                return Err(anyhow!(
                    "the VMM did not add {} within {:?}",
                    config.path_on_host,
                    BLOCK_PLUG_TIMEOUT
                ));
            }
            Ok(Err(error)) => {
                // The VMM has not this disk.
                if let Some(tree) = &self.vmm_tree {
                    if let Err(error) = tree.remove_disk(&config.path_on_host) {
                        error!(sl!(), "after a failed attach: {:?}", error);
                    }
                }
                return Err(error);
            }
        };

        if let Some(detail) = response {
            debug!(sl!(), "blockdev add response: {:?}", detail);

            let dev_info: PciDeviceInfo =
                serde_json::from_str(detail.as_str()).map_err(|e| anyhow!(e))?;
            self.device_ids.insert(device_id.clone(), dev_info.id);

            // Persist the cloud-hypervisor assigned PCI path back into the device
            // so it can be used later for removal / hot-unplug.
            let mut block_dev = device.lock().await;
            block_dev.config.pci_path = Some(Self::clh_pci_info_to_path(dev_info.bdf.as_str())?);
        }

        Ok(DeviceType::BlockModern(device))
    }

    /// See Hypervisor::clear_block_device(). A disk the VMM refused is not
    /// there; one it did not answer for is looked for by its path.
    pub(crate) async fn clear_block_device(&mut self, device: DeviceType) -> Result<()> {
        let DeviceType::BlockModern(block) = device else {
            return Ok(());
        };
        let path = block.lock().await.config.path_on_host.clone();
        if !self.unanswered_disks.contains_key(&path) {
            return Ok(());
        }
        tokio::time::timeout(BLOCK_CLEAR_TIMEOUT, self.remove_unanswered_disk(&path))
            .await
            .map_err(|_| anyhow!("the VMM has not answered for {path}, or still has it"))??;
        if let Some(tree) = &self.vmm_tree {
            tree.remove_disk(&path)?;
        }
        self.unanswered_disks.remove(&path);
        Ok(())
    }

    async fn remove_unanswered_disk(&mut self, path: &str) -> Result<()> {
        let id = match self.unanswered_disks.get(path).cloned().flatten() {
            Some(id) => id,
            None => {
                let info = cloud_hypervisor_vm_info(&self.api_socket).await?;
                let Some(id) = disk_at(&info, path)? else {
                    return Ok(());
                };
                // The VMM's configuration is without the disk as soon as its
                // removal began: from now on it is known by its name.
                self.unanswered_disks
                    .insert(path.to_string(), Some(id.clone()));
                let rm_data = VmRemoveDeviceData { id: id.clone() };
                if let Err(error) =
                    cloud_hypervisor_vm_device_remove(&self.api_socket, rm_data).await
                {
                    self.unanswered_disks.insert(path.to_string(), None);
                    return Err(error);
                }
                id
            }
        };
        // The VMM lists the disk's device until the guest released it.
        while cloud_hypervisor_vm_info(&self.api_socket)
            .await?
            .device_tree
            .is_some_and(|tree| tree.contains_key(&id))
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    }

    async fn handle_network_device(&mut self, device: NetworkDevice) -> Result<DeviceType> {
        let netdev = device.clone();

        let mut clh_net_config = NetConfig::try_from(device.config)?;
        // Nova Kata (ADR-052): the tap by its name, as at boot.
        clh_net_config.tap = Some(netdev.config.host_dev_name.clone());
        clh_net_config.id = None;
        set_network_offloads(
            &mut clh_net_config,
            self.config.network_info.enable_network_offloads,
        );
        clh_net_config.fds = None;
        let response = if is_rootless() {
            // The VMM may not open the tap itself.
            clh_net_config.tap = None;
            let files =
                open_named_tuntap(&netdev.config.host_dev_name, netdev.config.queue_num as u32)
                    .context("open named tuntap")?;
            let fds = files.iter().map(|f| f.as_raw_fd()).collect();
            cloud_hypervisor_vm_netdev_add_with_fds(&self.api_socket, clh_net_config, fds).await?
        } else {
            cloud_hypervisor_vm_netdev_add(&self.api_socket, clh_net_config).await?
        };

        if let Some(detail) = response {
            debug!(sl!(), "netdev add response: {:?}", detail);
            // The name the VMM gave the device is what removes it.
            let dev_info: PciDeviceInfo =
                serde_json::from_str(detail.as_str()).map_err(|e| anyhow!(e))?;
            self.device_ids.insert(
                network_device_key(&netdev.config.host_dev_name),
                dev_info.id,
            );
        }

        Ok(DeviceType::Network(netdev))
    }

    // Nova Kata (ADR-044). A device that was added with the VM is known to
    // the VMM by a name of its own choice; it is found by its MAC address.
    pub(crate) async fn remove_network_device(&mut self, device: NetworkDevice) -> Result<()> {
        let key = network_device_key(&device.config.host_dev_name);
        if !self.device_ids.contains_key(&key) {
            let mac = device
                .config
                .guest_mac
                .as_ref()
                .map(|mac| format!("{mac:?}"))
                .ok_or_else(|| anyhow!("network_update_conflict: the device has no MAC"))?;
            let info = cloud_hypervisor_vm_info(&self.api_socket)
                .await
                .context("read the devices of the VM")?;
            let named: Vec<String> = info
                .config
                .net
                .iter()
                .flatten()
                .filter(|net| net.mac.to_string().eq_ignore_ascii_case(&mac))
                .filter_map(|net| net.id.clone())
                .collect();
            if named.len() != 1 {
                return Err(anyhow!(
                    "network_update_conflict: {} devices of the VM have the MAC {}",
                    named.len(),
                    mac
                ));
            }
            self.device_ids.insert(key.clone(), named[0].clone());
        }
        self.inner_remove_device(&key).await?;
        self.device_ids.remove(&key);
        Ok(())
    }

    pub(crate) async fn get_shared_devices(
        &mut self,
    ) -> Result<(
        Option<Vec<FsConfig>>,
        Option<Vec<NetConfig>>,
        Option<Vec<DeviceConfig>>,
        Option<ProtectionDevConfig>,
        Option<Vec<DiskConfig>>,
    )> {
        let mut shared_fs_devices = Vec::<FsConfig>::new();
        let mut network_devices = Vec::<NetConfig>::new();
        let mut host_devices = Vec::<DeviceConfig>::new();
        let mut protection_device = ProtectionDevConfig::default();
        let mut boot_disks = Vec::<DiskConfig>::new();

        while let Some(dev) = self.pending_devices.pop() {
            match dev {
                DeviceType::ShareFs(dev) => {
                    let settings = ShareFsSettings::new(dev.config, self.vm_path.clone());

                    let mut fs_cfg = FsConfig::try_from(settings)?;
                    if is_rootless() {
                        fs_cfg.socket = link_rootless_vmm_socket(&self.id, &fs_cfg.socket)
                            .context("link rootless virtiofsd socket")?;
                    }
                    check_unix_socket_path_len(&fs_cfg.socket)?;

                    shared_fs_devices.push(fs_cfg);
                }
                DeviceType::Network(net_device) => {
                    let network_queues_pairs = net_device.config.queue_num;

                    let mut net_config = NetConfig::try_from(net_device.config.clone())?;
                    // Nova Kata (ADR-052): the tap by its name, which the
                    // VMM opens in its own network namespace, the sandbox's.
                    // A tap passed as fds does not live-migrate: the
                    // destination's VMM reopens the devices from the
                    // configuration it receives, by name.
                    net_config.tap = Some(net_device.config.host_dev_name.clone());
                    net_config.id = None;
                    set_network_offloads(
                        &mut net_config,
                        self.config.network_info.enable_network_offloads,
                    );
                    net_config.fds = None;
                    if is_rootless() {
                        // This VMM may not open the tap itself. It is opened
                        // here, in the sandbox's network namespace.
                        net_config.tap = None;
                        let netns = self.netns.clone().unwrap_or_default();
                        let _netns_guard = NetnsGuard::new(&netns).context("new netns guard")?;
                        let fds = open_named_tuntap(
                            &net_device.config.host_dev_name,
                            network_queues_pairs as u32,
                        )
                        .context("open named tuntap")?
                        .into_iter()
                        .map(|f| f.into_raw_fd())
                        .collect();
                        net_config.fds = Some(fds);
                    }

                    info!(
                        sl!(),
                        "network device queue pairs {:?}", network_queues_pairs
                    );
                    network_devices.push(net_config);
                }
                DeviceType::VfioModern(vfio_device) => {
                    let vfio = vfio_device.lock().await;
                    if vfio.device.device_type != VfioDeviceType::Normal {
                        return Err(anyhow!(
                            "cloud-hypervisor does not support such vfio devices"
                        ));
                    }
                    let device_config = DeviceConfig {
                        path: vfio.device.primary.sysfs_path.clone(),
                        id: Some(vfio.device_id.clone()),
                        iommu: false.into(),
                        ..Default::default()
                    };
                    info!(
                        sl!(),
                        "get host_devices primary device {:?}", vfio.device.primary
                    );
                    host_devices.push(device_config);
                }
                DeviceType::Protection(pdev) => {
                    let config = pdev.config;
                    match config {
                        ProtectionDeviceConfig::SevSnp(sevsnp_cfg) => {
                            if sevsnp_cfg.is_snp {
                                protection_device.host_data = sevsnp_cfg.host_data;
                            }
                        }
                        _ => info!(sl!(), "CH: unsupported protection device type"),
                    }
                }
                DeviceType::BlockModern(block_device) => {
                    let config = block_device.lock().await.config.clone();

                    if self.is_vm_boot_file(&config.path_on_host) {
                        // Already handled through the VmConfig payload/disks.
                        continue;
                    }

                    info!(sl!(), "cold-plugging block device {:?}", &config);

                    boot_disks.push(self.make_disk_config(&config)?);
                }
                _ => continue,
            }
        }

        Ok((
            Some(shared_fs_devices),
            Some(network_devices),
            Some(host_devices),
            Some(protection_device),
            Some(boot_disks),
        ))
    }
}

// Cloud Hypervisor rejects TSO or UFO without checksum offload, so the three
// offloads are always set together.
fn set_network_offloads(net_config: &mut NetConfig, enable: bool) {
    net_config.offload_csum = enable;
    net_config.offload_tso = enable;
    net_config.offload_ufo = enable;
}

impl TryFrom<NetworkConfig> for NetConfig {
    type Error = anyhow::Error;

    fn try_from(cfg: NetworkConfig) -> Result<Self, Self::Error> {
        if let Some(mac) = cfg.guest_mac {
            let net_config = NetConfig {
                tap: Some(cfg.host_dev_name.clone()),
                id: Some(cfg.virt_iface_name.clone()),
                // Kata counts RX/TX pairs; CLH counts individual virtqueues.
                num_queues: cfg.queue_num * 2,
                queue_size: cfg.queue_size as u16,
                mac: MacAddr { bytes: mac.0 },
                ..Default::default()
            };

            return Ok(net_config);
        }

        Err(anyhow!("Missing mac address for network device"))
    }
}

/// The rate limiter of a disk: its own limits (openstack-nova-kata ADR-051),
/// which refuse what Cloud Hypervisor cannot keep, or else the sandbox's.
fn disk_rate_limiter(
    blockdev_info: &kata_types::config::hypervisor::BlockDeviceInfo,
    config: &BlockConfigModern,
) -> Result<Option<RateLimiterConfig>> {
    if let Some(limits) = config.io_limits.as_ref() {
        return Ok(Some(limits.rate_limiter("cloud-hypervisor")?));
    }
    Ok(RateLimiterConfig::new(
        blockdev_info.disk_rate_limiter_bw_max_rate,
        blockdev_info.disk_rate_limiter_ops_max_rate,
        blockdev_info.disk_rate_limiter_bw_one_time_burst,
        blockdev_info.disk_rate_limiter_ops_one_time_burst,
    ))
}

#[cfg(test)]
mod nova_volume_qos_tests {
    use super::*;
    use crate::BlockIoLimits;

    #[test]
    fn nova_volume_qos_ch_disk_rate_limiter() {
        let mut info = kata_types::config::hypervisor::BlockDeviceInfo {
            disk_rate_limiter_bw_max_rate: 7,
            disk_rate_limiter_ops_max_rate: 9,
            ..Default::default()
        };
        info.disk_rate_limiter_ops_one_time_burst = Some(3);
        let mut config = BlockConfigModern::default();
        // Without limits of its own the disk keeps the sandbox's.
        assert_eq!(
            disk_rate_limiter(&info, &config).unwrap(),
            RateLimiterConfig::new(7, 9, None, Some(3))
        );
        config.io_limits = Some(BlockIoLimits {
            total_bytes_sec: Some(1048576),
            total_iops_sec: Some(200),
            ..Default::default()
        });
        let limiter = disk_rate_limiter(&info, &config).unwrap().unwrap();
        let bandwidth = limiter.bandwidth.unwrap();
        assert_eq!(
            (
                bandwidth.size,
                bandwidth.one_time_burst,
                bandwidth.refill_time
            ),
            (1048576, None, 1000)
        );
        let ops = limiter.ops.unwrap();
        assert_eq!(
            (ops.size, ops.one_time_burst, ops.refill_time),
            (200, None, 1000)
        );
        let mut disk = DiskConfig::try_from(config.clone()).unwrap();
        disk.rate_limiter_config = disk_rate_limiter(&info, &config).unwrap();
        let json = serde_json::to_value(&disk).unwrap();
        assert_eq!(json["rate_limiter_config"]["bandwidth"]["size"], 1048576);
        assert!(json["rate_limiter_config"]["bandwidth"]["one_time_burst"].is_null());
        assert_eq!(json["rate_limiter_config"]["ops"]["size"], 200);
        assert_eq!(json["rate_limiter_config"]["ops"]["refill_time"], 1000);
        // Read, write and size limits are refused, not approximated.
        config.io_limits = Some(BlockIoLimits {
            total_iops_sec: Some(200),
            size_iops_sec: Some(4096),
            ..Default::default()
        });
        assert_eq!(
            disk_rate_limiter(&info, &config).unwrap_err().to_string(),
            "volume_qos_unsupported: cloud-hypervisor cannot keep size_iops_sec"
        );
    }
}

impl TryFrom<BlockConfigModern> for DiskConfig {
    type Error = anyhow::Error;

    fn try_from(blkcfg: BlockConfigModern) -> Result<Self, Self::Error> {
        // Cloud Hypervisor rejects serials longer than the virtio-blk ID.
        if blkcfg.serial_override.len() > VIRTIO_BLK_ID_BYTES as usize {
            return Err(anyhow!(
                "virtio-blk serial must not exceed {VIRTIO_BLK_ID_BYTES} bytes"
            ));
        }

        // Cloud Hypervisor necessitates setting backing_files for VMDK.
        let (image_type, backing_files) = match blkcfg.source {
            BlockSourceFormat::Raw => (ImageType::Raw, false),
            BlockSourceFormat::Vmdk(_) => (ImageType::FlatVmdk, true),
        };

        let disk_config: DiskConfig = DiskConfig {
            path: Some(blkcfg.path_on_host.as_str().into()),
            serial: Some(blkcfg.serial_override),
            readonly: blkcfg.is_readonly,
            // Boot-time devices such as extensions leave queue settings unset.
            // Cloud Hypervisor requires nonzero values even for cold-plugged disks.
            num_queues: match blkcfg.num_queues {
                0 => DEFAULT_DISK_QUEUES,
                n => n,
            },
            queue_size: match blkcfg.queue_size {
                0 => DEFAULT_DISK_QUEUE_SIZE,
                sz => u16::try_from(sz)?,
            },
            // CLH fallocates writable disks to their full logical size when sparse is false.
            sparse: true,
            image_type,
            backing_files,
            ..Default::default()
        };

        Ok(disk_config)
    }
}

// Write the descriptor text file for a VMDK layout to the specified path
pub(crate) fn write_vmdk_descriptor(descriptor_path: &Path, vmdk: &VmdkConfig) -> Result<()> {
    let descriptor = validate_vmdk_layout(vmdk)?
        .render_descriptor_with(|extent| Ok(extent.path_on_host.clone()))?;

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(descriptor_path)
        .with_context(|| {
            format!(
                "create VMDK descriptor {} for cloud-hypervisor",
                descriptor_path.display()
            )
        })?;
    file.write_all(descriptor.as_bytes()).with_context(|| {
        format!(
            "write VMDK descriptor {} for cloud-hypervisor",
            descriptor_path.display()
        )
    })?;

    Ok(())
}

#[derive(Debug)]
pub struct ShareFsSettings {
    cfg: ShareFsConfig,
    vm_path: String,
}

impl ShareFsSettings {
    pub fn new(cfg: ShareFsConfig, vm_path: String) -> Self {
        ShareFsSettings { cfg, vm_path }
    }
}

impl TryFrom<ShareFsSettings> for FsConfig {
    type Error = anyhow::Error;

    fn try_from(settings: ShareFsSettings) -> Result<Self, Self::Error> {
        let cfg = settings.cfg;
        let vm_path = settings.vm_path;

        let num_queues = cfg.queue_num as usize;
        let queue_size = u16::try_from(cfg.queue_size)?;

        let socket_path = if cfg.sock_path.starts_with('/') {
            PathBuf::from(cfg.sock_path)
        } else {
            PathBuf::from(vm_path).join(cfg.sock_path)
        };

        let fs_cfg = FsConfig {
            tag: cfg.mount_tag,
            socket: socket_path,
            num_queues,
            queue_size,
            ..Default::default()
        };

        Ok(fs_cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Address;
    use rstest::rstest;

    #[actix_rt::test]
    async fn test_cold_plug_guest_extension_images() {
        let mut ch = CloudHypervisorInner::default();
        ch.config.boot_info.image = "/rootfs.img".into();

        for (path, serial) in [
            ("/rootfs.img", ""),
            ("/coco.img", "extension-coco"),
            ("/devkit.img", "extension-devkit"),
            ("/initdata.img", ""),
        ] {
            let device = BlockDeviceModern {
                device_id: path.into(),
                attach_count: 0,
                config: BlockConfigModern {
                    path_on_host: path.into(),
                    serial_override: serial.into(),
                    is_readonly: true,
                    ..Default::default()
                },
            };
            ch.add_device(DeviceType::BlockModern(Arc::new(Mutex::new(device))))
                .await
                .unwrap();
        }

        let (_, _, _, _, disks) = ch.get_shared_devices().await.unwrap();
        let disks = disks.unwrap();
        // The boot rootfs is configured separately, so only extensions and
        // initdata belong in the shared disks returned here.
        assert!(disks
            .iter()
            .all(|disk| disk.path.as_ref() != Some(&PathBuf::from("/rootfs.img"))));
        assert_eq!(disks.len(), 3);
        for (disk, (path, serial)) in disks.iter().zip([
            ("/coco.img", Some("extension-coco")),
            ("/devkit.img", Some("extension-devkit")),
            ("/initdata.img", Some("")),
        ]) {
            assert_eq!(disk.path, Some(PathBuf::from(path)));
            assert!(disk.readonly);
            assert_eq!(disk.serial.as_deref(), serial);
            assert_eq!(disk.num_queues, DEFAULT_DISK_QUEUES);
            assert_eq!(disk.queue_size, DEFAULT_DISK_QUEUE_SIZE);
            let json = serde_json::to_value(disk).unwrap();
            if let Some(serial) = serial {
                assert_eq!(json["serial"], serial);
            } else {
                assert!(json.get("serial").is_none());
            }
        }
        assert!(ch.pending_devices.is_empty());
    }

    /// Answers the requests in turn and returns their request lines.
    fn vmm_that_answers(
        mut stream: std::os::unix::net::UnixStream,
        answers: Vec<Option<ch_config::VmInfo>>,
    ) -> std::thread::JoinHandle<Vec<String>> {
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut requests = vec![];
            for answer in answers {
                let mut request = String::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = stream.read(&mut buf).unwrap();
                    assert_ne!(n, 0, "no request, only {request:?}");
                    request.push_str(std::str::from_utf8(&buf[..n]).unwrap());
                    let Some((head, body)) = request.split_once("\r\n\r\n") else {
                        continue;
                    };
                    let length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("Content-Length: "))
                        .map_or(0, |length| length.trim().parse().unwrap());
                    if body.len() >= length {
                        break;
                    }
                }
                requests.push(request.lines().next().unwrap().to_string());
                let response = match answer {
                    Some(info) => {
                        let body = serde_json::to_string(&info).unwrap();
                        format!(
                            "HTTP/1.1 200 \r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    None => "HTTP/1.1 204 \r\n\r\n".to_string(),
                };
                stream.write_all(response.as_bytes()).unwrap();
            }
            requests
        })
    }

    /// A disk the VMM added after the shim stopped waiting is removed, and
    /// is gone only when the guest released it.
    #[actix_rt::test]
    async fn a_volume_added_late_is_cleared() {
        let mut plugged = ch_config::VmInfo::default();
        // Zero is left out of the JSON, which cannot be read back then.
        plugged.config.cpus.max_phys_bits = 46;
        plugged.config.disks = Some(vec![DiskConfig {
            path: Some("/dev/slow".into()),
            id: Some("_disk7".into()),
            ..Default::default()
        }]);
        plugged.device_tree = Some(std::collections::HashMap::from([(
            "_disk7".to_string(),
            ch_config::DeviceNode::default(),
        )]));
        let mut leaving = plugged.clone();
        leaving.config.disks = None;
        let mut gone = leaving.clone();
        gone.device_tree = None;

        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let vmm = vmm_that_answers(
            theirs,
            vec![
                Some(plugged),
                None,
                Some(leaving.clone()),
                Some(gone.clone()),
                Some(leaving),
                Some(gone),
            ],
        );
        let mut ch = CloudHypervisorInner {
            api_socket: Arc::new(Mutex::new(Some(ours))),
            ..Default::default()
        };
        let device = || {
            DeviceType::BlockModern(Arc::new(Mutex::new(BlockDeviceModern {
                device_id: "dev1".into(),
                attach_count: 0,
                config: BlockConfigModern {
                    path_on_host: "/dev/slow".into(),
                    ..Default::default()
                },
            })))
        };
        // The VMM answered for it: nothing is asked and nothing removed.
        ch.clear_block_device(device()).await.unwrap();

        ch.unanswered_disks.insert("/dev/slow".into(), None);
        ch.clear_block_device(device()).await.unwrap();
        assert!(ch.unanswered_disks.is_empty());

        // The guest had not released it in time: its removal began, and the
        // VMM's configuration is without it.
        ch.unanswered_disks
            .insert("/dev/slow".into(), Some("_disk7".into()));
        ch.clear_block_device(device()).await.unwrap();
        assert!(ch.unanswered_disks.is_empty());

        let requests = vmm.join().unwrap();
        let removals = requests.iter().filter(|r| r.contains("vm.remove-device"));
        assert_eq!(removals.count(), 1);
    }

    /// A block device that has become larger is announced to the VM with the
    /// size it has on the host, by the name Cloud Hypervisor gave the disk.
    #[actix_rt::test]
    async fn test_update_block_device_resizes_the_disk() {
        let disk = tempfile::NamedTempFile::new().unwrap();
        disk.as_file().set_len(3 << 20).unwrap();
        let device = |path: &str| {
            DeviceType::BlockModern(Arc::new(Mutex::new(BlockDeviceModern {
                device_id: "dev1".into(),
                attach_count: 1,
                config: BlockConfigModern {
                    path_on_host: path.into(),
                    ..Default::default()
                },
            })))
        };
        let path = disk.path().to_str().unwrap();

        let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut ch = CloudHypervisorInner {
            api_socket: Arc::new(Mutex::new(Some(ours))),
            ..Default::default()
        };
        // Not plugged: nothing may be sent.
        assert!(ch.update_device(device(path)).await.is_err());

        let vmm = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut request = String::new();
            let mut buf = [0u8; 1024];
            while !request.contains('}') {
                let n = theirs.read(&mut buf).unwrap();
                assert_ne!(n, 0, "no request, only {request:?}");
                request.push_str(std::str::from_utf8(&buf[..n]).unwrap());
            }
            theirs.write_all(b"HTTP/1.1 204 \r\n\r\n").unwrap();
            request
        });
        ch.device_ids.insert("dev1".into(), "_disk7".into());
        ch.update_device(device(path)).await.unwrap();
        drop(ch);

        let request = vmm.join().unwrap();
        assert!(
            request.starts_with("PUT /api/v1/vm.resize-disk HTTP/1.1"),
            "{}",
            request
        );
        let body = &request[request.find('{').unwrap()..];
        let body: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"id": "_disk7", "desired_size": 3 << 20})
        );
    }

    #[rstest]
    #[case(0, 0, DEFAULT_DISK_QUEUES, DEFAULT_DISK_QUEUE_SIZE)]
    #[case(2, 256, 2, 256)]
    #[case(0, 256, DEFAULT_DISK_QUEUES, 256)]
    #[case(2, 0, 2, DEFAULT_DISK_QUEUE_SIZE)]
    fn test_disk_queue_settings(
        #[case] num_queues: usize,
        #[case] queue_size: u32,
        #[case] expected_queues: usize,
        #[case] expected_size: u16,
    ) {
        let disk = DiskConfig::try_from(BlockConfigModern {
            num_queues,
            queue_size,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(disk.num_queues, expected_queues);
        assert_eq!(disk.queue_size, expected_size);
    }

    #[test]
    fn test_vmdk_disk_config_uses_backing_files() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.raw");
        let second = dir.path().join("second.raw");
        let descriptor = dir.path().join("merged_fs.vmdk");
        let mut vmdk = VmdkConfig::default();
        vmdk.push_extent(first.to_str().unwrap(), 1, 0);
        vmdk.push_extent(second.to_str().unwrap(), 2, 0);

        let disk = CloudHypervisorInner::default()
            .make_disk_config(&BlockConfigModern {
                path_on_host: descriptor.display().to_string(),
                source: BlockSourceFormat::Vmdk(vmdk.clone()),
                is_readonly: true,
                ..Default::default()
            })
            .unwrap();

        assert_eq!(disk.path, Some(descriptor.clone()));
        assert_eq!(disk.image_type, ImageType::FlatVmdk);
        assert!(disk.backing_files);
        write_vmdk_descriptor(&descriptor, &vmdk).unwrap();
        let contents = std::fs::read_to_string(&descriptor).unwrap();
        assert!(contents.contains(&format!("RW 1 FLAT \"{}\" 0", first.display())));
        assert!(contents.contains(&format!("RW 2 FLAT \"{}\" 0", second.display())));
    }

    #[test]
    fn test_disk_queue_size_overflow() {
        assert!(DiskConfig::try_from(BlockConfigModern {
            queue_size: u16::MAX as u32 + 1,
            ..Default::default()
        })
        .is_err());
    }

    #[rstest]
    #[case("", true)]
    #[case("extension-012345678", true)]
    #[case("extension-0123456789", true)]
    #[case("extension-01234567890", false)]
    fn test_disk_serial_length(#[case] serial: &str, #[case] is_valid: bool) {
        let result = DiskConfig::try_from(BlockConfigModern {
            serial_override: serial.into(),
            ..Default::default()
        });
        assert_eq!(result.is_ok(), is_valid);
    }

    #[rstest]
    #[case(1)]
    #[case(2)]
    #[case(4)]
    fn test_networkconfig_to_netconfig(#[case] queue_pairs: usize) {
        let mut cfg = NetworkConfig {
            host_dev_name: String::from("tap0"),
            virt_iface_name: String::from("eth0"),
            queue_size: 256,
            queue_num: queue_pairs,
            guest_mac: None,
            index: 1,
            allow_duplicate_mac: false,
            use_generic_irq: None,
            use_shared_irq: None,
            pci_path: None,
        };

        let net = NetConfig::try_from(cfg.clone());
        assert_eq!(
            net.unwrap_err().to_string(),
            "Missing mac address for network device"
        );

        let v: [u8; 6] = [10, 11, 128, 3, 4, 5];
        let mac_address = Address(v);
        cfg.guest_mac = Some(mac_address.clone());

        let expected = NetConfig {
            tap: Some(cfg.host_dev_name.clone()),
            id: Some(cfg.virt_iface_name.clone()),
            num_queues: cfg.queue_num * 2,
            queue_size: cfg.queue_size as u16,
            mac: MacAddr { bytes: v },
            ..Default::default()
        };

        let net = NetConfig::try_from(cfg);
        assert!(net.is_ok());
        assert_eq!(net.unwrap(), expected);
    }

    #[rstest]
    #[case(false)]
    #[case(true)]
    fn test_set_network_offloads(#[case] enable: bool) {
        let mut net = NetConfig::default();
        set_network_offloads(&mut net, enable);
        assert_eq!(
            (net.offload_csum, net.offload_tso, net.offload_ufo),
            (enable, enable, enable)
        );
    }

    #[tokio::test]
    async fn test_network_queue_validation() {
        let mut clh = CloudHypervisorInner::default();
        clh.config.cpu_info.default_vcpus = 4.0;
        for state in [VmmState::NotReady, VmmState::VmRunning] {
            clh.state = state;
            for queue_num in [0, 5] {
                let device = NetworkDevice {
                    config: NetworkConfig {
                        queue_num,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let error = clh
                    .add_device(DeviceType::Network(device))
                    .await
                    .unwrap_err();
                assert!(error.to_string().contains("must be normalized"));
            }
        }
    }
}

#[cfg(test)]
mod nova_shares_ch_tests {
    use super::*;

    #[test]
    fn nova_shares_ch_boot_fs_configs() {
        let vm_path = String::from("/run/kata/s");
        let config = |tag: &str, sock: &str| ShareFsConfig {
            host_shared_path: String::from("/srv/share"),
            fs_type: String::from(VIRTIO_FS),
            sock_path: String::from(sock),
            mount_tag: String::from(tag),
            queue_size: 1024,
            queue_num: 1,
            ..Default::default()
        };
        let main = FsConfig::try_from(ShareFsSettings::new(
            config("kataShared", "/run/kata/s/root/virtiofsd.sock"),
            vm_path.clone(),
        ))
        .unwrap();
        let share = FsConfig::try_from(ShareFsSettings::new(
            config("share-a", "/run/kata/s/root/virtiofsd-share-0.sock"),
            vm_path,
        ))
        .unwrap();
        assert_eq!(share.tag, "share-a");
        assert_eq!(
            share.socket,
            PathBuf::from("/run/kata/s/root/virtiofsd-share-0.sock")
        );
        assert_eq!((share.num_queues, share.queue_size), (1, 1024));
        // Cloud Hypervisor names a device without an id itself (_fs0, _fs1).
        assert!(main.id.is_none() && share.id.is_none());
        assert_ne!(main.tag, share.tag);
        assert_ne!(main.socket, share.socket);
    }
}

#[cfg(test)]
mod nova_disk_serial_ch_tests {
    use super::*;

    #[test]
    fn nova_disk_serial_ch_is_the_given_one_or_none() {
        let disk = DiskConfig::try_from(BlockConfigModern {
            path_on_host: "/dev/rbd0".into(),
            serial_override: "5b0c1d2e-3f40-4a5b-8".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(disk.serial.as_deref(), Some("5b0c1d2e-3f40-4a5b-8"));
        let disk = DiskConfig::try_from(BlockConfigModern {
            path_on_host: "/dev/rbd1".into(),
            ..Default::default()
        })
        .unwrap();
        // Empty, not None: Cloud Hypervisor would make one up from the
        // backing file's device and inode numbers.
        assert_eq!(disk.serial.as_deref(), Some(""));
        assert!(serde_json::to_string(&disk)
            .unwrap()
            .contains("\"serial\":\"\""));
    }
}
