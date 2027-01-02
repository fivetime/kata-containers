// Copyright (c) 2019-2023 Alibaba Cloud
// Copyright (c) 2019-2023 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{anyhow, Context, Result};
use kata_sys_util::rand::RandomBytes;
use kata_types::config::hypervisor::{
    BlockDeviceInfo, SharedFsInfo, TopologyConfigInfo, VIRTIO_SCSI,
};
use tokio::sync::{Mutex, RwLock};

use crate::{
    vfio_device::{VfioDeviceModernHandle, VfioDeviceType},
    vhost_user_blk::VhostUserBlkDevice,
    BlockConfigModern, BlockDeviceModern, BlockDeviceModernHandle, HybridVsockDevice, Hypervisor,
    NetworkDevice, PCIePortDevice, ProtectionDevice, ShareFsDevice, VhostUserConfig,
    VhostUserNetDevice, VsockDevice, KATA_BLK_DEV_TYPE, KATA_CCW_DEV_TYPE, KATA_MMIO_BLK_DEV_TYPE,
    KATA_NVDIMM_DEV_TYPE, KATA_SCSI_DEV_TYPE, VIRTIO_BLOCK_CCW, VIRTIO_BLOCK_MMIO,
    VIRTIO_BLOCK_PCI, VIRTIO_PMEM,
};

use super::{
    topology::PCIeTopology,
    util::{get_host_path, get_virt_drive_name, DEVICE_TYPE_BLOCK},
    Device, DeviceConfig, DeviceType,
};

pub type ArcMutexDevice = Arc<Mutex<dyn Device>>;

macro_rules! declare_index {
    ($self:ident, $index:ident, $released_index:ident) => {{
        let current_index = if let Some(index) = $self.$released_index.pop() {
            index
        } else {
            $self.$index
        };
        $self.$index += 1;
        Ok(current_index)
    }};
}

macro_rules! release_index {
    ($self:ident, $index:ident, $released_index:ident) => {{
        $self.$released_index.push($index);
        $self.$released_index.sort_by(|a, b| b.cmp(a));
    }};
}

/// block_index and released_block_index are used to search an available block index
/// in Sandbox.
/// pmem_index and released_pmem_index are used to search an available pmem index
/// in Sandbox.
///
/// @pmem_index generally default is 0 for <pmem0>;
/// @block_index generally default is 0 for <vda>;
/// @released_pmem_index for pmem devices removed and indexes will released at the same time.
/// @released_block_index for blk devices removed and indexes will released at the same time.
#[derive(Clone, Debug, Default)]
struct SharedInfo {
    pmem_index: u64,
    block_index: u64,
    released_pmem_index: Vec<u64>,
    released_block_index: Vec<u64>,
    // Nova Kata (ADR-052): on a migration's destination, the index each
    // block device (by its host path) had on the source.
    block_index_pins: HashMap<String, u64>,
}

impl SharedInfo {
    async fn new() -> Self {
        SharedInfo {
            pmem_index: 0,
            block_index: 0,
            released_pmem_index: vec![],
            released_block_index: vec![],
            block_index_pins: HashMap::new(),
        }
    }

    /// The pinned indexes are held back from the free ones: the counter
    /// starts after the highest, and the lower indexes no pin names are the
    /// free ones, so a device without a pin never takes a pinned index.
    fn set_block_index_pins(&mut self, pins: HashMap<String, u64>) -> Result<()> {
        if self.block_index != 0 || !self.released_block_index.is_empty() {
            return Err(anyhow!(
                "migration_invalid: block indexes are pinned after a block device was added"
            ));
        }
        let pinned: std::collections::HashSet<u64> = pins.values().copied().collect();
        if pinned.len() != pins.len() {
            return Err(anyhow!(
                "migration_invalid: two block devices pin one index"
            ));
        }
        if let Some(highest) = pinned.iter().max() {
            self.block_index = highest + 1;
            self.released_block_index = (0..*highest).filter(|i| !pinned.contains(i)).collect();
            self.released_block_index.sort_by(|a, b| b.cmp(a));
        }
        self.block_index_pins = pins;
        Ok(())
    }

    /// The index of a block device: its pin, which is taken once, or a free
    /// one.
    fn declare_block_index_for(&mut self, path: &str) -> Result<u64> {
        if let Some(index) = self.block_index_pins.remove(path) {
            return Ok(index);
        }
        self.declare_device_index(false)
    }

    fn declare_device_index(&mut self, is_pmem: bool) -> Result<u64> {
        if is_pmem {
            declare_index!(self, pmem_index, released_pmem_index)
        } else {
            declare_index!(self, block_index, released_block_index)
        }
    }

    fn release_device_index(&mut self, index: u64, is_pmem: bool) {
        if is_pmem {
            release_index!(self, index, released_pmem_index);
        } else {
            release_index!(self, index, released_block_index);
        }
    }
}

// Device manager will manage the lifecycle of sandbox device
#[derive(Debug)]
pub struct DeviceManager {
    devices: HashMap<String, ArcMutexDevice>,
    hypervisor: Arc<dyn Hypervisor>,
    shared_info: SharedInfo,
    pcie_topology: Option<PCIeTopology>,
    /// Block devices whose attach failed and that the hypervisor has not
    /// confirmed to be gone. Each keeps its index until then.
    failed_blocks: Vec<FailedBlock>,
    /// The devices the sandbox keeps attached by itself: see hold_device().
    held: HashSet<String>,
}

#[derive(Debug)]
struct FailedBlock {
    device: Arc<Mutex<BlockDeviceModern>>,
    path: String,
    index: u64,
    is_pmem: bool,
}

impl DeviceManager {
    pub async fn new(
        hypervisor: Arc<dyn Hypervisor>,
        topo_config: Option<&TopologyConfigInfo>,
    ) -> Result<Self> {
        let devices = HashMap::<String, ArcMutexDevice>::new();
        Ok(DeviceManager {
            devices,
            hypervisor,
            shared_info: SharedInfo::new().await,
            pcie_topology: PCIeTopology::new(topo_config),
            failed_blocks: Vec::new(),
            held: HashSet::new(),
        })
    }

    /// Keeps a device attached when the container that has it is given up:
    /// the guest goes on with its volume, and the next container finds it
    /// there.
    pub async fn hold_device(&mut self, device_id: &str) -> Result<()> {
        if self.held.contains(device_id) {
            return Ok(());
        }
        let device = self
            .devices
            .get(device_id)
            .ok_or_else(|| anyhow!("device with specified ID hasn't been created. {device_id}"))?;
        device.lock().await.increase_attach_count().await?;
        self.held.insert(device_id.to_string());
        Ok(())
    }

    /// Lets go of a device hold_device() has kept, when a container has it.
    pub async fn release_held_device(&mut self, device_id: &str) -> Result<()> {
        if !self.held.remove(device_id) {
            return Ok(());
        }
        self.try_remove_device(device_id).await
    }

    pub fn get_pcie_topology(&self) -> Option<PCIeTopology> {
        self.pcie_topology.clone()
    }

    /// Resolve the requested queue pairs before creating the NIC and its TAP.
    pub async fn network_queue_pairs(&self, requested: usize) -> usize {
        let pairs = requested.clamp(1, self.hypervisor.network_queue_limit().await);
        if pairs < requested {
            info!(
                sl!(),
                "Reducing network queue pairs from {requested} to {pairs}"
            );
        }
        pairs
    }

    /// The plugged block device that is `path_on_host`, and its configuration,
    /// by which the guest knows it.
    pub async fn find_block_device(
        &self,
        path_on_host: &str,
    ) -> Result<(DeviceType, BlockConfigModern)> {
        for device in self.devices.values() {
            let info = device.lock().await.get_device_info().await;
            let DeviceType::BlockModern(block) = &info else {
                continue;
            };
            let config = block.lock().await.config.clone();
            if config.path_on_host == path_on_host {
                return Ok((info, config));
            }
        }
        Err(anyhow!("{path_on_host} is not plugged into this sandbox"))
    }

    /// Have the hypervisor take up the size the host device has now.
    pub async fn resize_block_device(&self, path_on_host: &str) -> Result<BlockConfigModern> {
        let (device, config) = self.find_block_device(path_on_host).await?;
        self.hypervisor.update_device(device).await?;
        Ok(config)
    }

    async fn get_block_device_info(&self) -> BlockDeviceInfo {
        self.hypervisor.hypervisor_config().await.blockdev_info
    }

    async fn get_shared_fs_info(&self) -> SharedFsInfo {
        self.hypervisor.hypervisor_config().await.shared_fs
    }

    /// Have the hypervisor clear the block devices whose attach failed. One
    /// it cannot clear yet is kept and tried again when the next block device
    /// is added or a device removed.
    async fn clear_failed_blocks(&mut self) {
        for failed in std::mem::take(&mut self.failed_blocks) {
            let device = DeviceType::BlockModern(failed.device.clone());
            match self.hypervisor.clear_block_device(device).await {
                Ok(()) => self
                    .shared_info
                    .release_device_index(failed.index, failed.is_pmem),
                Err(error) => {
                    warn!(
                        sl!(),
                        "what is left of block device {} stays: {:?}", failed.path, error
                    );
                    self.failed_blocks.push(failed);
                }
            }
        }
    }

    async fn try_add_device(&mut self, device_id: &str) -> Result<()> {
        // find the device
        let device = self
            .devices
            .get(device_id)
            .context("failed to find device")?;

        let mut device_guard = device.lock().await;
        // attach device
        let result = device_guard
            .attach(&mut self.pcie_topology.as_mut(), self.hypervisor.as_ref())
            .await;
        // handle attach error
        if let Err(e) = result {
            match device_guard.get_device_info().await {
                DeviceType::VfioModern(device) => {
                    let config = &device.lock().await.config;
                    if config.dev_type == DEVICE_TYPE_BLOCK {
                        if let Some((index, _)) = config.virt_path.as_ref() {
                            self.shared_info.release_device_index(*index, false);
                        }
                    }
                }
                DeviceType::VhostUserBlk(device) => {
                    self.shared_info
                        .release_device_index(device.config.index, false);
                }
                DeviceType::BlockModern(device) => {
                    let (path, index, is_pmem) = {
                        let cfg = &device.lock().await.config;
                        (
                            cfg.path_on_host.clone(),
                            cfg.index,
                            cfg.driver_option == *KATA_NVDIMM_DEV_TYPE,
                        )
                    };
                    self.failed_blocks.push(FailedBlock {
                        device,
                        path,
                        index,
                        is_pmem,
                    });
                }
                _ => {
                    debug!(sl!(), "no need to do release device index.");
                }
            }

            drop(device_guard);
            self.devices.remove(device_id);
            self.clear_failed_blocks().await;

            return Err(e);
        }

        Ok(())
    }

    /// Nova Kata (ADR-044): take the network device of the host interface
    /// from the running guest. The device leaves the manager only when the
    /// hypervisor has removed it.
    pub async fn remove_network_device(&mut self, host_dev_name: &str) -> Result<()> {
        let device_id = self
            .find_device(host_dev_name.to_owned())
            .await
            .ok_or_else(|| {
                anyhow!(
                    "network_update_conflict: no device of host interface {}",
                    host_dev_name
                )
            })?;
        let DeviceType::Network(device) = self.get_device_info(&device_id).await? else {
            return Err(anyhow!(
                "network_update_conflict: {} is no network device",
                host_dev_name
            ));
        };
        if !self.hypervisor.supports_network_removal() {
            return Err(anyhow!(
                "network_update_unsupported: this hypervisor removes no network device"
            ));
        }
        self.hypervisor
            .remove_network_device(device)
            .await
            .context("remove network device")?;
        self.devices.remove(&device_id);
        Ok(())
    }

    pub async fn try_remove_device(&mut self, device_id: &str) -> Result<()> {
        if let Some(dev) = self.devices.get(device_id) {
            let mut device_guard = dev.lock().await;

            // Snapshot all state needed after detach before changing the reference count.
            let device_info = device_guard.get_device_info().await;
            let (still_in_use, is_pmem) = detach_metadata(&device_info).await;
            let index = device_guard
                .detach(&mut self.pcie_topology.as_mut(), self.hypervisor.as_ref())
                .await?;

            // If it's still in use, it should be just skipped.
            if still_in_use {
                return Ok(());
            }

            if let Some(i) = index {
                self.shared_info.release_device_index(i, is_pmem);
            }

            drop(device_guard);
            self.devices.remove(device_id);
            self.clear_failed_blocks().await;

            return Ok(());
        }

        Err(anyhow!(
            "device with specified ID hasn't been created. {}",
            device_id
        ))
    }

    async fn get_device_info(&self, device_id: &str) -> Result<DeviceType> {
        if let Some(dev) = self.devices.get(device_id) {
            return Ok(dev.lock().await.get_device_info().await);
        }

        Err(anyhow!(
            "device with specified ID hasn't been created. {}",
            device_id
        ))
    }

    async fn find_device(&self, host_path: String) -> Option<String> {
        for (device_id, dev) in &self.devices {
            match dev.lock().await.get_device_info().await {
                DeviceType::VhostUserBlk(device) => {
                    if device.config.socket_path == host_path {
                        return Some(device_id.to_string());
                    }
                }
                DeviceType::Network(device) => {
                    if device.config.host_dev_name == host_path {
                        return Some(device_id.to_string());
                    }
                }
                DeviceType::ShareFs(device) => {
                    if device.config.host_shared_path == host_path {
                        return Some(device_id.to_string());
                    }
                }
                DeviceType::VhostUserNetwork(device) => {
                    if device.config.socket_path == host_path {
                        return Some(device_id.to_string());
                    }
                }
                DeviceType::VfioModern(device) => {
                    if device.lock().await.config.iommu_group_devnode == Path::new(&host_path) {
                        return Some(device_id.to_string());
                    }
                }
                DeviceType::BlockModern(device) => {
                    if device.lock().await.config.path_on_host == host_path {
                        return Some(device_id.to_string());
                    }
                }
                DeviceType::HybridVsock(_)
                | DeviceType::Vsock(_)
                | DeviceType::Protection(_)
                | DeviceType::PortDevice(_) => {
                    continue;
                }
            }
        }

        None
    }

    /// Nova Kata (ADR-052): on a migration's destination, every block
    /// device takes the index it had on the source.
    pub fn set_block_index_pins(&mut self, pins: HashMap<String, u64>) -> Result<()> {
        self.shared_info.set_block_index_pins(pins)
    }

    /// Nova Kata (ADR-052): the block devices of the sandbox, by host path
    /// and index, for a migration's manifest; the guest image (a pmem
    /// device) is the profile's own and is not listed.
    pub async fn migration_blocks(&self) -> Vec<crate::migration::BlockPin> {
        // The guest's own image is the VMM's, the same on every host: a
        // QEMU NVDIMM, a Cloud Hypervisor disk. It is none of the instance's.
        let boot = self.hypervisor.hypervisor_config().await.boot_info;
        let mut pins = Vec::new();
        for device in self.devices.values() {
            if let DeviceType::BlockModern(block) = device.lock().await.get_device_info().await {
                let config = block.lock().await.config.clone();
                if config.driver_option == *KATA_NVDIMM_DEV_TYPE
                    || (!boot.image.is_empty() && config.path_on_host == boot.image)
                    || (!boot.initrd.is_empty() && config.path_on_host == boot.initrd)
                {
                    continue;
                }
                // Which devices are copied is the gateway's to say, by
                // what the root is; the shim names them all alike.
                pins.push(crate::migration::BlockPin {
                    path: config.path_on_host,
                    index: config.index,
                    copy: false,
                    bus: None,
                    slot: None,
                });
            }
        }
        pins.sort_by_key(|pin| pin.index);
        pins
    }

    fn get_dev_virt_path(
        &mut self,
        dev_type: &str,
        is_pmem: bool,
    ) -> Result<Option<(u64, String)>> {
        self.get_dev_virt_path_for(dev_type, is_pmem, None)
    }

    fn get_dev_virt_path_for(
        &mut self,
        dev_type: &str,
        is_pmem: bool,
        host_path: Option<&str>,
    ) -> Result<Option<(u64, String)>> {
        let virt_path = if dev_type == DEVICE_TYPE_BLOCK {
            let current_index = match host_path {
                Some(path) if !is_pmem => self.shared_info.declare_block_index_for(path)?,
                _ => self.shared_info.declare_device_index(is_pmem)?,
            };
            let drive_name = if is_pmem {
                format!("pmem{current_index}")
            } else {
                get_virt_drive_name(current_index as i32)?
            };
            let virt_path_name = format!("/dev/{drive_name}");
            Some((current_index, virt_path_name))
        } else {
            // only dev_type is block, otherwise, it's None.
            None
        };

        Ok(virt_path)
    }

    async fn new_device(&mut self, device_config: &DeviceConfig) -> Result<String> {
        // device ID must be generated by manager instead of device itself
        // in case of ID collision
        let device_id = self.new_device_id()?;
        let dev: ArcMutexDevice = match device_config {
            DeviceConfig::BlockCfgModern(config) => {
                if let Some(device_matched_id) = self.find_device(config.path_on_host.clone()).await
                {
                    // A device is shared only with the limits it was added with.
                    if let DeviceType::BlockModern(device) =
                        self.get_device_info(&device_matched_id).await?
                    {
                        if device.lock().await.config.io_limits != config.io_limits {
                            return Err(anyhow!(
                                "volume_qos_conflict: {} is attached with other limits",
                                config.path_on_host
                            ));
                        }
                    }
                    return Ok(device_matched_id);
                }

                // The same volume is not plugged twice.
                self.clear_failed_blocks().await;
                if self
                    .failed_blocks
                    .iter()
                    .any(|failed| failed.path == config.path_on_host)
                {
                    return Err(anyhow!(
                        "volume_update_pending: the hypervisor has not settled the last attach of {}",
                        config.path_on_host
                    ));
                }

                self.create_block_device_modern(config, device_id.clone())
                    .await
                    .context("failed to create block device modern")?
            }
            DeviceConfig::VfioModernCfg(config) => {
                let dev_host_path = config.host_path.clone();
                if let Some(device_matched_id) = self.find_device(dev_host_path.clone()).await {
                    return Ok(device_matched_id);
                }

                let virt_path = self.get_dev_virt_path(&config.dev_type, false)?;
                let mut vfio_base = config.clone();
                vfio_base.iommu_group_devnode = PathBuf::from(dev_host_path);
                vfio_base.virt_path = virt_path;

                match VfioDeviceModernHandle::new(device_id.clone(), &vfio_base) {
                    Ok(device) => Arc::new(Mutex::new(device)),
                    Err(err) => {
                        if let Some((index, _)) = vfio_base.virt_path.as_ref() {
                            self.shared_info.release_device_index(*index, false);
                        }
                        return Err(err);
                    }
                }
            }
            DeviceConfig::VhostUserBlkCfg(config) => {
                // try to find the device, found and just return id.
                if let Some(dev_id_matched) = self.find_device(config.socket_path.clone()).await {
                    info!(
                        sl!(),
                        "vhost blk device with path:{:?} found. just return device id: {:?}",
                        config.socket_path.clone(),
                        dev_id_matched
                    );

                    return Ok(dev_id_matched);
                }

                self.create_vhost_blk_device(config, device_id.clone())
                    .await
                    .context("failed to create vhost blk device")?
            }
            DeviceConfig::NetworkCfg(config) => {
                // try to find the device, found and just return id.
                let host_path = config.host_dev_name.as_str();
                if let Some(dev_id_matched) = self.find_device(host_path.to_owned()).await {
                    info!(
                        sl!(),
                        "network device with path:{:?} found. return network device id: {:?}",
                        host_path,
                        dev_id_matched
                    );

                    return Ok(dev_id_matched);
                }

                Arc::new(Mutex::new(NetworkDevice::new(device_id.clone(), config)))
            }
            DeviceConfig::VhostUserNetworkCfg(config) => {
                if let Some(dev_id) = self.find_device(config.socket_path.clone()).await {
                    info!(
                        sl!(),
                        "vhost-user-net device {} found, just return device id {}",
                        config.socket_path,
                        dev_id
                    );
                    return Ok(dev_id);
                }

                Arc::new(Mutex::new(VhostUserNetDevice::new(
                    device_id.clone(),
                    config.clone(),
                )))
            }
            DeviceConfig::HybridVsockCfg(hvconfig) => {
                // No need to do find device for hybrid vsock device.
                Arc::new(Mutex::new(HybridVsockDevice::new(&device_id, hvconfig)))
            }
            DeviceConfig::VsockCfg(vconfig) => {
                // No need to do find device for vsock device.
                Arc::new(Mutex::new(
                    VsockDevice::new(device_id.clone(), vconfig).await?,
                ))
            }
            DeviceConfig::ShareFsCfg(config) => {
                // Try to find the sharefs device. If found, just return matched device id.
                if let Some(device_id_matched) =
                    self.find_device(config.host_shared_path.clone()).await
                {
                    info!(
                        sl!(),
                        "share-fs device with path:{:?} found, device id: {:?}",
                        config.host_shared_path,
                        device_id_matched
                    );
                    return Ok(device_id_matched);
                }

                Arc::new(Mutex::new(ShareFsDevice::new(&device_id, config)))
            }
            DeviceConfig::ProtectionDevCfg(pconfig) => {
                // No need to do find device for protection device.
                Arc::new(Mutex::new(ProtectionDevice::new(
                    device_id.clone(),
                    pconfig,
                )))
            }
            DeviceConfig::PortDeviceCfg(config) => {
                Arc::new(Mutex::new(PCIePortDevice::new(&device_id, config)))
            }
        };

        // register device to devices
        self.devices.insert(device_id.clone(), dev.clone());

        Ok(device_id)
    }

    async fn create_vhost_blk_device(
        &mut self,
        config: &VhostUserConfig,
        device_id: String,
    ) -> Result<ArcMutexDevice> {
        // TODO virtio-scsi
        let mut vhu_blk_config = config.clone();

        match vhu_blk_config.driver_option.as_str() {
            // convert the block driver to kata type
            VIRTIO_BLOCK_MMIO => {
                vhu_blk_config.driver_option = KATA_MMIO_BLK_DEV_TYPE.to_string();
            }
            VIRTIO_BLOCK_PCI => {
                vhu_blk_config.driver_option = KATA_BLK_DEV_TYPE.to_string();
            }
            _ => {
                return Err(anyhow!(
                    "unsupported driver type {}",
                    vhu_blk_config.driver_option
                ));
            }
        };

        // generate block device index and virt path
        // safe here, Block device always has virt_path.
        if let Some(virt_path) = self.get_dev_virt_path(DEVICE_TYPE_BLOCK, false)? {
            vhu_blk_config.index = virt_path.0;
            vhu_blk_config.virt_path = virt_path.1;
        }

        Ok(Arc::new(Mutex::new(VhostUserBlkDevice::new(
            device_id,
            vhu_blk_config,
        ))))
    }

    async fn create_block_device_modern(
        &mut self,
        config: &BlockConfigModern,
        device_id: String,
    ) -> Result<ArcMutexDevice> {
        let mut block_config = config.clone();
        let mut is_pmem = false;

        match block_config.driver_option.as_str() {
            VIRTIO_BLOCK_MMIO => {
                block_config.driver_option = KATA_MMIO_BLK_DEV_TYPE.to_string();
            }
            VIRTIO_BLOCK_PCI => {
                block_config.driver_option = KATA_BLK_DEV_TYPE.to_string();
            }
            VIRTIO_BLOCK_CCW => {
                block_config.driver_option = KATA_CCW_DEV_TYPE.to_string();
            }
            VIRTIO_PMEM => {
                block_config.driver_option = KATA_NVDIMM_DEV_TYPE.to_string();
                is_pmem = true;
            }
            VIRTIO_SCSI => {
                block_config.driver_option = KATA_SCSI_DEV_TYPE.to_string();
            }
            _ => {
                return Err(anyhow!(
                    "unsupported driver type {}",
                    block_config.driver_option
                ));
            }
        };

        if block_config.path_on_host.is_empty() {
            block_config.path_on_host =
                get_host_path(DEVICE_TYPE_BLOCK, config.major, config.minor, None)
                    .context("failed to get host path")?;
        }

        let host_path = block_config.path_on_host.clone();
        if let Some(virt_path) =
            self.get_dev_virt_path_for(DEVICE_TYPE_BLOCK, is_pmem, Some(&host_path))?
        {
            block_config.index = virt_path.0;
            block_config.virt_path = virt_path.1;
        }

        Ok(Arc::new(Mutex::new(BlockDeviceModernHandle::new(
            device_id,
            block_config,
        ))))
    }

    // device ID must be generated by device manager instead of device itself
    // in case of ID collision
    fn new_device_id(&self) -> Result<String> {
        for _ in 0..5 {
            let rand_bytes = RandomBytes::new(8);
            // Keep the "dev_" prefix so the ID always starts with an alphabetic
            // character. Some hypervisors, e.g. QEMU (see id_wellformed() in
            // util/id.c), reject IDs starting with a digit, which would make
            // device_add intermittently fail with "Invalid qdev ID '<id>'".
            let id = format!("dev_{rand_bytes:x}");

            // check collision in devices
            if !self.devices.contains_key(&id) {
                return Ok(id);
            }
        }

        Err(anyhow!("ID are exhausted"))
    }

    async fn try_update_device(&mut self, updated_config: &DeviceConfig) -> Result<()> {
        let device_id = match updated_config {
            DeviceConfig::ShareFsCfg(config) => {
                // Try to find the sharefs device.
                // If found, just return the matched device id, otherwise return an error.
                if let Some(device_id_matched) =
                    self.find_device(config.host_shared_path.clone()).await
                {
                    device_id_matched
                } else {
                    return Err(anyhow!(
                        "no matching device was found to do the update operation"
                    ));
                }
            }
            // TODO for other Device Type
            _ => {
                return Err(anyhow!("update device with unsupported device type"));
            }
        };

        // get the original device
        let target_device = self
            .get_device_info(&device_id)
            .await
            .context("get device failed")?;

        // update device with the updated configuration.
        let updated_device: ArcMutexDevice = match target_device {
            DeviceType::ShareFs(mut device) => {
                if let DeviceConfig::ShareFsCfg(config) = updated_config {
                    // update the mount_config.
                    device.config.mount_config = config.mount_config.clone();
                }
                Arc::new(Mutex::new(device))
            }
            _ => return Err(anyhow!("update unsupported device type")),
        };

        // do handle update
        if let Err(e) = updated_device
            .lock()
            .await
            .update(self.hypervisor.as_ref())
            .await
        {
            debug!(sl!(), "update device with device id: {:?}", &device_id);
            return Err(e);
        }

        // Finally, we update the Map in Device Manager
        self.devices.insert(device_id, updated_device);

        Ok(())
    }
}

// Many scenarios have similar steps when adding devices. so to reduce duplicated code,
// we should create a common method abstracted and use it in various scenarios.
// do_handle_device:
// (1) new_device with DeviceConfig and return device_id;
// (2) try_add_device with device_id and do really add device;
// (3) return device info of device's info;
pub async fn do_handle_device(
    d: &RwLock<DeviceManager>,
    dev_info: &DeviceConfig,
) -> Result<DeviceType> {
    // One lock for all three steps: new_device() may hand back the id of a
    // device another owner is detaching, and the final detach removes it.
    let mut device_manager = d.write().await;
    let device_id = device_manager
        .new_device(dev_info)
        .await
        .context("failed to create device")?;

    device_manager
        .try_add_device(&device_id)
        .await
        .context("failed to add device")?;

    device_manager
        .get_device_info(&device_id)
        .await
        .context("failed to get device info")
}

pub async fn do_update_device(
    d: &RwLock<DeviceManager>,
    updated_config: &DeviceConfig,
) -> Result<()> {
    d.write()
        .await
        .try_update_device(updated_config)
        .await
        .context("failed to update device")?;

    Ok(())
}

pub async fn get_block_device_info(d: &RwLock<DeviceManager>) -> BlockDeviceInfo {
    d.read().await.get_block_device_info().await
}

pub async fn get_shared_fs_info(d: &RwLock<DeviceManager>) -> SharedFsInfo {
    d.read().await.get_shared_fs_info().await
}

async fn detach_metadata(device_info: &DeviceType) -> (bool, bool) {
    match device_info {
        DeviceType::VhostUserBlk(device) => (device.attach_count > 1, false),
        DeviceType::BlockModern(device) => {
            let device = device.lock().await;
            (
                device.attach_count > 1,
                device.config.driver_option == *KATA_NVDIMM_DEV_TYPE,
            )
        }
        DeviceType::VfioModern(device) => (device.lock().await.attach_count > 1, false),
        _ => (false, false),
    }
}

/// Returns the APQN list for a cold-plugged VFIO-AP device whose
/// `iommu_group_devnode` matches `host_path`, or `None` if no such device is
/// registered in the device manager.
///
/// Used by `handler_devices` to bypass `do_handle_device` for VFIO-AP devices
/// that were cold-plugged before VM boot.  VFIO-AP devices have no PCIe BDF so
/// the BDF-keyed `cold_plug_bdfs` map cannot catch them; this lookup fills that
/// gap without touching reference counts or the QMP hot-plug path.
pub async fn find_cold_plugged_vfio_ap(
    d: &RwLock<DeviceManager>,
    host_path: &str,
) -> Option<Vec<String>> {
    // Avoid holding the DeviceManager read-lock across .await points.
    let devices: Vec<ArcMutexDevice> = {
        let dm = d.read().await;
        dm.devices.values().cloned().collect()
    };
    for dev in devices {
        if let DeviceType::VfioModern(inner) = dev.lock().await.get_device_info().await {
            let guard = inner.lock().await;
            if guard.device.device_type == VfioDeviceType::MediatedAp
                && guard.config.iommu_group_devnode == Path::new(host_path)
            {
                return Some(guard.config.ap_devices.clone());
            }
        }
    }
    None
}

// SPDX-License-Identifier: Apache-2.0
impl DeviceManager {
    pub fn supports_block_growth(&self) -> bool {
        self.hypervisor.supports_block_growth()
    }
    /// Caller holds the manager write lock and the owning attachment lock.
    /// Lookup only an existing device ID; never create or search by display path.
    pub async fn grow_block_device(&mut self, device_id: &str, requested: u64) -> Result<()> {
        let handle = self
            .devices
            .get(device_id)
            .context("block growth device is absent")?;
        let device = handle.lock().await;
        let info = device.get_device_info().await;
        self.hypervisor.grow_block_device(info, requested).await
    }
}

#[cfg(test)]
mod tests {
    use super::{do_handle_device, Device, DeviceManager, PCIeTopology, SharedInfo};
    use crate::{
        device::{device_manager::get_block_device_info, DeviceConfig, DeviceType},
        qemu::Qemu,
        BlockConfigModern, KATA_BLK_DEV_TYPE,
    };
    use anyhow::{anyhow, Context, Result};
    use kata_types::config::hypervisor::TopologyConfigInfo;
    use std::collections::HashMap;
    use std::sync::Arc;
    use tests_utils::load_test_config;
    use tokio::sync::{Mutex, RwLock};

    #[derive(Debug)]
    struct SharedTestDevice(Arc<Mutex<crate::BlockDeviceModern>>);

    #[async_trait::async_trait]
    impl Device for SharedTestDevice {
        async fn attach(
            &mut self,
            _: &mut Option<&mut PCIeTopology>,
            _: &dyn crate::Hypervisor,
        ) -> Result<()> {
            self.0.lock().await.attach_count += 1;
            Ok(())
        }

        async fn detach(
            &mut self,
            _: &mut Option<&mut PCIeTopology>,
            _: &dyn crate::Hypervisor,
        ) -> Result<Option<u64>> {
            let mut device = self.0.lock().await;
            device.attach_count -= 1;
            Ok((device.attach_count == 0).then_some(device.config.index))
        }

        async fn update(&mut self, _: &dyn crate::Hypervisor) -> Result<()> {
            unreachable!()
        }

        async fn get_device_info(&self) -> DeviceType {
            DeviceType::BlockModern(self.0.clone())
        }

        async fn increase_attach_count(&mut self) -> Result<bool> {
            unreachable!()
        }

        async fn decrease_attach_count(&mut self) -> Result<bool> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn attach_keeps_shared_device_alive_during_another_owners_detach() {
        let config = BlockConfigModern {
            path_on_host: "/dev/shared-attach-race-test".into(),
            driver_option: "virtio-blk-pci".into(),
            ..Default::default()
        };
        let block = Arc::new(Mutex::new(crate::BlockDeviceModern {
            device_id: "shared".into(),
            attach_count: 1,
            config: config.clone(),
        }));
        let mut manager = DeviceManager::new(Arc::new(Qemu::new()), None)
            .await
            .unwrap();
        manager.devices.insert(
            "shared".into(),
            Arc::new(Mutex::new(SharedTestDevice(block.clone()))),
        );
        let manager = RwLock::new(manager);
        let device_config = DeviceConfig::BlockCfgModern(config);

        // Pause lookup at the shared device while it holds the manager lock.
        let block_guard = block.lock().await;
        let attach = do_handle_device(&manager, &device_config);
        tokio::pin!(attach);
        tokio::select! {
            biased;
            result = &mut attach => panic!("lookup should be pending: {:?}", result),
            _ = std::future::ready(()) => {}
        }

        // Queue the other owner's final detach before allowing lookup to finish.
        let detach = async { manager.write().await.try_remove_device("shared").await };
        tokio::pin!(detach);
        tokio::select! {
            biased;
            result = &mut detach => panic!("detach should be pending: {:?}", result),
            _ = std::future::ready(()) => {}
        }
        drop(block_guard);

        let (attached, detached) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(attach, detach)
        })
        .await
        .unwrap();
        assert!(
            matches!(attached.unwrap(), DeviceType::BlockModern(device) if Arc::ptr_eq(&device, &block))
        );
        detached.unwrap();
        assert_eq!(block.lock().await.attach_count, 1);
        assert!(manager.read().await.devices.contains_key("shared"));
    }

    #[cfg(has_cloud_hypervisor)]
    #[tokio::test]
    async fn test_network_queue_pairs() {
        use crate::{ch::CloudHypervisor, Hypervisor};
        use kata_types::config::hypervisor::Hypervisor as HypervisorConfig;

        let clh = Arc::new(CloudHypervisor::new());
        let dm = DeviceManager::new(clh.clone(), None).await.unwrap();
        for (cpus, requested, expected) in [
            (1.0, 8, 1),
            (4.0, 8, 4),
            (4.0, 2, 2),
            (4.0, 4, 4),
            (1.5, 8, 2),
            (4.0, 0, 1),
            (128.0, 512, 128),
            (512.0, 256, 256),
            (512.0, 512, 256),
        ] {
            let mut config = HypervisorConfig::default();
            config.cpu_info.default_vcpus = cpus;
            config.network_info.network_queues = requested as u32;
            clh.set_hypervisor_config(config).await;
            assert_eq!(dm.network_queue_pairs(requested).await, expected);
            assert_eq!(
                clh.hypervisor_config().await.network_info.network_queues,
                requested as u32
            );
        }

        let dm = DeviceManager::new(Arc::new(Qemu::new()), None)
            .await
            .unwrap();
        assert_eq!(dm.network_queue_pairs(8).await, 8);
        assert_eq!(dm.network_queue_pairs(256).await, 256);
        assert_eq!(dm.network_queue_pairs(512).await, 256);
    }

    #[tokio::test]
    async fn pinned_block_indexes_are_kept_and_free_ones_fill_the_holes() {
        let mut info = SharedInfo::new().await;
        info.set_block_index_pins(HashMap::from([
            ("/dev/rbd3".to_string(), 0),
            ("/dev/rbd5".to_string(), 3),
        ]))
        .unwrap();
        // A device without a pin takes a free index, never a pinned one.
        assert_eq!(info.declare_block_index_for("/other").unwrap(), 1);
        assert_eq!(info.declare_block_index_for("/dev/rbd5").unwrap(), 3);
        assert_eq!(info.declare_block_index_for("/dev/rbd3").unwrap(), 0);
        assert_eq!(info.declare_block_index_for("/another").unwrap(), 2);
        // The counter moves on with every index declared (upstream's
        // declare_index!), so the next ones are new and unique.
        let third = info.declare_block_index_for("/a-third").unwrap();
        assert!(third > 3);
        // A pin is taken once.
        assert!(info.declare_block_index_for("/dev/rbd3").unwrap() > third);
    }

    #[tokio::test]
    async fn block_indexes_are_pinned_before_any_device() {
        let mut info = SharedInfo::new().await;
        info.declare_device_index(false).unwrap();
        assert!(info
            .set_block_index_pins(HashMap::from([("/a".to_string(), 0)]))
            .is_err());
        let mut info = SharedInfo::new().await;
        assert!(info
            .set_block_index_pins(HashMap::from([
                ("/a".to_string(), 1),
                ("/b".to_string(), 1)
            ]))
            .is_err());
    }

    async fn new_device_manager() -> Result<Arc<RwLock<DeviceManager>>> {
        let hypervisor_name: &str = "qemu";
        let toml_config = load_test_config(hypervisor_name.to_owned())?;
        let topo_config = TopologyConfigInfo::new(&toml_config);
        let hypervisor_config = toml_config
            .hypervisor
            .get(hypervisor_name)
            .ok_or_else(|| anyhow!("failed to get hypervisor for {}", hypervisor_name))?;

        let hypervisor = Qemu::new();
        hypervisor
            .set_hypervisor_config(hypervisor_config.clone())
            .await;

        let dm = Arc::new(RwLock::new(
            DeviceManager::new(Arc::new(hypervisor), topo_config.as_ref())
                .await
                .context("device manager")?,
        ));

        Ok(dm)
    }

    #[actix_rt::test]
    async fn test_new_block_device() {
        let dm = new_device_manager().await;
        assert!(dm.is_ok());

        let d = dm.unwrap();
        let block_driver = get_block_device_info(&d).await.block_device_driver;
        let dev_info = DeviceConfig::BlockCfgModern(BlockConfigModern {
            path_on_host: "/dev/dddzzz".to_string(),
            driver_option: block_driver,
            ..Default::default()
        });
        let new_device_result = d.write().await.new_device(&dev_info).await;
        assert!(new_device_result.is_ok());

        let device_id = new_device_result.unwrap();
        let devices_info_result = d.read().await.get_device_info(&device_id).await;
        assert!(devices_info_result.is_ok());

        let device_info = devices_info_result.unwrap();
        if let DeviceType::BlockModern(device_lock) = device_info {
            let device = device_lock.lock().await;
            assert_eq!(device.config.driver_option, KATA_BLK_DEV_TYPE);
        } else {
            assert_eq!(1, 0)
        }
    }

    #[actix_rt::test]
    async fn test_shared_block_device_is_retained_until_last_detach() {
        let d = new_device_manager().await.unwrap();
        let block_driver = get_block_device_info(&d).await.block_device_driver;
        let dev_info = DeviceConfig::BlockCfgModern(BlockConfigModern {
            path_on_host: "/dev/shared-test-device".to_string(),
            driver_option: block_driver,
            ..Default::default()
        });

        let device_id = d.write().await.new_device(&dev_info).await.unwrap();
        d.write().await.try_add_device(&device_id).await.unwrap();
        let matched_id = d.write().await.new_device(&dev_info).await.unwrap();
        assert_eq!(device_id, matched_id);
        d.write().await.try_add_device(&matched_id).await.unwrap();

        d.write().await.try_remove_device(&device_id).await.unwrap();

        let device_info = d.read().await.get_device_info(&device_id).await.unwrap();
        assert!(
            matches!(device_info, DeviceType::BlockModern(device) if device.lock().await.attach_count == 1)
        );
    }

    #[tokio::test]
    async fn test_new_device_id_format() {
        let dm = new_device_manager().await.unwrap();
        let guard = dm.read().await;
        for _ in 0..100 {
            let id = guard.new_device_id().unwrap();
            assert!(id.starts_with("dev_"));
            assert!(
                id.chars().next().unwrap().is_ascii_alphabetic(),
                "qdev ID must start with an ASCII alphabetic character for QEMU"
            );
        }
    }
}
