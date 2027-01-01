// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

#[macro_use]
extern crate slog;

logging::logger_with_subsystem!(sl, "hypervisor");

pub mod device;
pub mod hypervisor_persist;
pub mod migration;
pub mod migration_tls;
pub use device::driver::*;
pub use device::pci_path::PciPath;
use device::DeviceType;
#[cfg(has_dragonball)]
pub mod dragonball;
// Firecracker upstream only releases binaries for x86_64 and aarch64
// (see https://github.com/firecracker-microvm/firecracker/releases), so there
// is no point compiling the in-tree driver on other architectures. Use the
// same architecture gate as `ch` (further down in this file) for consistency.
#[cfg(has_firecracker)]
pub mod firecracker;
#[cfg(any(test, has_kernel_params))]
mod kernel_param;
#[cfg(has_openvmm)]
pub mod openvmm;
mod param;
#[cfg(feature = "qemu")]
pub mod qemu;
#[cfg(feature = "remote")]
pub mod remote;
pub mod selinux;
pub use param::Param;
pub mod utils;
pub mod vmm_jail;
use std::{collections::HashMap, path::PathBuf};

#[cfg(has_cloud_hypervisor)]
pub mod ch;

use anyhow::Result;
use async_trait::async_trait;
use hypervisor_persist::HypervisorState;
use kata_types::capabilities::{Capabilities, CapabilityBits};
use kata_types::config::hypervisor::{
    Hypervisor as HypervisorConfig, RootlessUser, MAX_NETWORK_QUEUES,
};

pub use kata_types::config::hypervisor::HYPERVISOR_NAME_CH;

#[cfg(has_openvmm)]
pub use kata_types::config::hypervisor::HYPERVISOR_NAME_OPENVMM;

/// A start that fails with this spawned no VMM, so its caller has no exit
/// to confirm before it cleans up.
#[derive(Debug, thiserror::Error)]
#[error("{0:#}")]
pub struct VmmNotSpawned(pub anyhow::Error);

cfg_if::cfg_if! {
    if #[cfg(any(test, has_kernel_params))] {
        // Config which driver to use as vm root dev
        const VM_ROOTFS_DRIVER_BLK: &str = "virtio-blk-pci";
        const VM_ROOTFS_DRIVER_BLK_CCW: &str = "virtio-blk-ccw";
        const VM_ROOTFS_DRIVER_PMEM: &str = "virtio-pmem";
        const VM_ROOTFS_DRIVER_MMIO: &str = "virtio-blk-mmio";

        //Configure the root corresponding to the driver
        const VM_ROOTFS_ROOT_BLK: &str = "/dev/vda1";
        const VM_ROOTFS_ROOT_PMEM: &str = "/dev/pmem0p1";
    }
}

// before using hugepages for VM, we need to mount hugetlbfs
// /dev/hugepages will be the mount point
// mkdir -p /dev/hugepages
// mount -t hugetlbfs none /dev/hugepages
pub const HUGETLBFS: &str = "hugetlbfs";
// Constants required for Dragonball VMM when enabled.
// Gated on both feature and arch so they activate together with `pub mod
// dragonball;` above (the dragonball crate only builds on x86_64/aarch64).
#[cfg(has_dragonball)]
const DEV_HUGEPAGES: &str = "/dev/hugepages";
#[cfg(has_dragonball)]
const SHMEM: &str = "shmem";
#[cfg(has_dragonball)]
const HUGE_SHMEM: &str = "hugeshmem";

pub const HYPERVISOR_DRAGONBALL: &str = "dragonball";
pub const HYPERVISOR_QEMU: &str = "qemu";
pub const HYPERVISOR_FIRECRACKER: &str = "firecracker";
pub const HYPERVISOR_REMOTE: &str = "remote";

pub const DEFAULT_HYBRID_VSOCK_NAME: &str = "kata.hvsock";
pub const JAILER_ROOT: &str = "root";

/// default hotplug timeout: how long Dragonball waits for the guest to
/// confirm a hotplug. The wait ends at the confirmation; 250 ms failed the
/// insert of a sandbox's root while its guest was still booting under load
/// (openstack-nova-kata, 2026-10-25, two of twenty-one cluster members).
#[allow(dead_code)]
const DEFAULT_HOTPLUG_TIMEOUT: u64 = 10_000;

// Used only by the dragonball, cloud-hypervisor and firecracker drivers, all
// of which are gated to `target_arch = "x86_64"|"aarch64"`. Without the gate
// here, `cargo clippy --all-features -- -D warnings` (i.e. what `make check`
// runs via utils.mk's `standard_rust_check`) fails on s390x/ppc64le/riscv64gc
// with `enum VmmState is never used`.
#[cfg(any(has_dragonball, has_firecracker, has_cloud_hypervisor, has_openvmm))]
#[derive(PartialEq, Debug, Clone)]
pub(crate) enum VmmState {
    NotReady,
    #[cfg(any(
        feature = "dragonball",
        feature = "firecracker",
        feature = "cloud-hypervisor"
    ))]
    VmmServerReady,
    VmRunning,
}

// vcpu mapping from vcpu number to thread number
#[derive(Debug, Default)]
pub struct VcpuThreadIds {
    pub vcpus: HashMap<u32, u32>,
}

#[derive(Debug, Default)]
pub struct MemoryConfig {
    pub slot: u32,
    pub size_mb: u32,
    pub addr: u64,
    pub probe: bool,
}

#[async_trait]
pub trait Hypervisor: std::fmt::Debug + Send + Sync {
    // vm manager
    async fn prepare_vm(
        &self,
        id: &str,
        netns: Option<String>,
        annotations: &HashMap<String, String>,
        selinux_label: Option<String>,
    ) -> Result<()>;
    async fn start_vm(&self, timeout: i32) -> Result<()>;
    async fn stop_vm(&self) -> Result<()>;
    async fn wait_vm(&self) -> Result<i32>;
    async fn pause_vm(&self) -> Result<()>;
    async fn save_vm(&self) -> Result<()>;
    async fn resume_vm(&self) -> Result<()>;
    async fn resize_vcpu(&self, old_vcpus: u32, new_vcpus: u32) -> Result<(u32, u32)>; // returns (old_vcpus, new_vcpus)
    async fn resize_memory(&self, new_mem_mb: u32) -> Result<(u32, MemoryConfig)>;

    // device manager
    async fn add_device(&self, device: DeviceType) -> Result<DeviceType>;
    async fn remove_device(&self, device: DeviceType) -> Result<()>;
    async fn update_device(&self, device: DeviceType) -> Result<()>;
    /// Make sure the VM has nothing of a block device whose add_device
    /// failed. A VMM that reads a slow volume may plug it after the shim
    /// stopped waiting; such a device is removed. An error says that it is
    /// not known to be gone, or that the VMM has not answered yet.
    async fn clear_block_device(&self, _device: DeviceType) -> Result<()> {
        Ok(())
    }
    /// Nova Kata (ADR-044): whether remove_network_device takes a virtio-net
    /// device from the running guest. remove_device never does: it is the
    /// teardown of a sandbox that stops.
    fn supports_network_removal(&self) -> bool {
        false
    }
    /// Take the virtio-net device from the running guest and release its
    /// host interface. It returns once the VMM holds the interface no more.
    async fn remove_network_device(&self, _device: NetworkDevice) -> Result<()> {
        Err(anyhow::anyhow!(
            "network_update_unsupported: this hypervisor removes no network device"
        ))
    }
    /// Nova Kata (ADR-052): whether this VMM live-migrates its VM.
    fn supports_live_migration(&self) -> bool {
        false
    }
    /// Begin sending the running VM to `uri`; it returns once the transfer
    /// began. migration_progress says how it stands.
    async fn migration_send(&self, _uri: &str, _params: &migration::MigrationParams) -> Result<()> {
        Err(anyhow::anyhow!(
            "migration_unsupported: this hypervisor does not live-migrate"
        ))
    }
    async fn migration_progress(&self) -> Result<migration::MigrationProgress> {
        Err(anyhow::anyhow!(
            "migration_unsupported: this hypervisor does not live-migrate"
        ))
    }
    async fn migration_cancel(&self) -> Result<()> {
        Err(anyhow::anyhow!(
            "migration_unsupported: this hypervisor does not live-migrate"
        ))
    }
    /// Begin receiving into the VM that prepare_vm started to receive,
    /// once its devices are in place.
    async fn migration_receive(&self) -> Result<()> {
        Err(anyhow::anyhow!(
            "migration_unsupported: this hypervisor does not live-migrate"
        ))
    }

    /// Nova Kata (ADR-064): the disks (path, read-only) of a VM that arrives
    /// with its devices, which the VMM opens by the paths of this host. They
    /// are those of this host's own container, not those the source sends.
    async fn migration_admit_disks(&self, _disks: Vec<(String, bool)>) -> Result<()> {
        Ok(())
    }
    /// The network devices of the running VM, by their guest MAC.
    async fn migration_networks(&self) -> Result<Vec<migration::NetworkPin>> {
        Err(anyhow::anyhow!(
            "migration_unsupported: this hypervisor does not live-migrate"
        ))
    }
    /// The PCI place of each block device on a bridge, by its index
    /// (ADR-058); a VMM that carries its own device configuration has none.
    async fn migration_block_places(&self) -> Result<HashMap<u64, (String, i64)>> {
        Ok(HashMap::new())
    }
    fn supports_block_growth(&self) -> bool {
        false
    }
    async fn grow_block_device(&self, _device: DeviceType, _requested: u64) -> Result<()> {
        Err(anyhow::anyhow!(
            "block growth unsupported by this hypervisor"
        ))
    }

    // utils
    async fn get_agent_socket(&self) -> Result<String>;
    async fn disconnect(&self);
    async fn hypervisor_config(&self) -> HypervisorConfig;
    /// Queue-pair limit applied before endpoint creation.
    /// Backends may override this with a stricter limit.
    async fn network_queue_limit(&self) -> usize {
        MAX_NETWORK_QUEUES as usize
    }
    async fn get_thread_ids(&self) -> Result<VcpuThreadIds>;
    async fn get_pids(&self) -> Result<Vec<u32>>;
    async fn get_vmm_master_tid(&self) -> Result<u32>;
    async fn get_ns_path(&self) -> Result<String>;
    async fn cleanup(&self) -> Result<()>;
    async fn check(&self) -> Result<()>;
    async fn get_jailer_root(&self) -> Result<String>;
    async fn save_state(&self) -> Result<HypervisorState>;
    async fn capabilities(&self) -> Result<Capabilities>;
    async fn get_hypervisor_metrics(&self) -> Result<String>;
    async fn set_capabilities(&self, flag: CapabilityBits);
    async fn set_guest_memory_block_size(&self, size: u32);
    async fn guest_memory_block_size(&self) -> u32;
    async fn get_passfd_listener_addr(&self) -> Result<(String, u32)>;

    async fn set_rootless_user(&self, _user: RootlessUser) -> Result<()> {
        Err(anyhow::anyhow!(
            "updating the rootless user is not supported for this hypervisor"
        ))
    }

    /// Return the host Unix socket used by this VMM for TDX quote generation.
    /// A VMM that uses another transport, or does not support guest quote
    /// generation, returns `None`.
    async fn tdx_quote_socket_path(&self, _config: &TdxConfig) -> Result<Option<PathBuf>> {
        Ok(None)
    }

    /// Resolve the in-guest PCIe path for a cold-plugged physical-endpoint VF
    /// by querying QMP (query-pci + device search by QEMU device ID).
    /// Only meaningful after the VM has started and QMP is initialised.
    /// Default: Err (non-QEMU hypervisors do not support this).
    async fn resolve_vfio_device_pci_path(&self, hostdev_id: &str) -> Result<PciPath> {
        Err(anyhow::anyhow!(
            "resolve_vfio_device_pci_path not supported for this hypervisor (device: {})",
            hostdev_id
        ))
    }
}
