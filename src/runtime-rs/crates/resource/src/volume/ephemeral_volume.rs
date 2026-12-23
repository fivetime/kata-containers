// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use std::path::{Path, PathBuf};

use super::Volume;
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use hypervisor::device::device_manager::DeviceManager;
use kata_sys_util::mount::{get_mount_path, get_mount_type};
use kata_types::mount::{kata_guest_sandbox_dir, KATA_EPHEMERAL_VOLUME_TYPE};
use nix::sys::stat::stat;
use nix::sys::statfs::{statfs, TMPFS_MAGIC};
use oci_spec::runtime as oci;
use tokio::sync::RwLock;

/// The size of the tmpfs mounted at `source`, in bytes: what the kubelet
/// made of the volume's sizeLimit and of the pod's memory limit.
fn host_tmpfs_size(source: &Path) -> Option<u64> {
    let fs = statfs(source).ok()?;
    if fs.filesystem_type() != TMPFS_MAGIC {
        return None;
    }

    (fs.blocks() as u64).checked_mul(fs.block_size() as u64)
}

/// The size option for the volume in the guest, where a tmpfs without one
/// has half of the memory. Only a size below that is passed: the host's is
/// the memory limit of the pod and its overhead, or that of the node, where
/// the volume has no sizeLimit, and each is more than the guest has.
fn guest_size_option(host_size: Option<u64>, vm_memory_mb: u32) -> Option<String> {
    let guest_default = (u64::from(vm_memory_mb) << 20) / 2;

    host_size
        .filter(|size| *size > 0 && *size < guest_default)
        .map(|size| format!("size={size}"))
}

#[derive(Debug)]
pub(crate) struct EphemeralVolume {
    mount: oci::Mount,
    storage: Option<agent::Storage>,
}

impl EphemeralVolume {
    pub(crate) fn new(m: &oci::Mount, vm_memory_mb: u32) -> Result<Self> {
        if m.source().is_none() {
            return Err(anyhow!(format!(
                "got a wrong volume without source: {:?}",
                m
            )));
        }

        // refer to the golang `handleEphemeralStorage` code at
        // https://github.com/kata-containers/kata-containers/blob/9516286f6dd5cfd6b138810e5d7c9e01cf6fc043/src/runtime/virtcontainers/kata_agent.go#L1354

        let source = &get_mount_path(m.source());
        let file_stat =
            stat(Path::new(source)).with_context(|| format!("mount source {source}"))?;

        // if volume's gid isn't root group(default group), this means there's
        // an specific fsGroup is set on this local volume, then it should pass
        // to guest.
        let mut dir_options = if file_stat.st_gid != 0 {
            vec![format!("fsgid={}", file_stat.st_gid)]
        } else {
            vec![]
        };

        // The kubelet sizes the tmpfs on the host, where nothing is written:
        // the volume the container writes to is the one in the guest.
        dir_options.extend(guest_size_option(
            host_tmpfs_size(Path::new(source)),
            vm_memory_mb,
        ));

        let file_name = Path::new(source)
            .file_name()
            .context(format!("get file name from {:?}", m.source()))?;
        let source = Path::new(kata_guest_sandbox_dir().as_str())
            .join(KATA_EPHEMERAL_VOLUME_TYPE)
            .join(file_name)
            .into_os_string()
            .into_string()
            .map_err(|e| anyhow!("failed to get ephemeral path {:?}", e))?;

        // Create a storage struct so that kata agent is able to create
        // tmpfs backed volume inside the VM
        let ephemeral_storage = agent::Storage {
            driver: String::from(KATA_EPHEMERAL_VOLUME_TYPE),
            driver_options: Vec::new(),
            source: String::from("tmpfs"),
            fs_type: String::from("tmpfs"),
            fs_group: None,
            options: dir_options,
            mount_point: source.clone(),
            shared: false,
        };

        let mut mount = oci::Mount::default();
        mount.set_destination(m.destination().clone());
        mount.set_typ(Some("bind".to_string()));
        mount.set_source(Some(PathBuf::from(&source)));
        mount.set_options(m.options().clone());

        Ok(Self {
            mount,
            storage: Some(ephemeral_storage),
        })
    }
}

#[async_trait]
impl Volume for EphemeralVolume {
    fn get_volume_mount(&self) -> anyhow::Result<Vec<oci::Mount>> {
        Ok(vec![self.mount.clone()])
    }

    fn get_storage(&self) -> Result<Vec<agent::Storage>> {
        let s = if let Some(s) = self.storage.as_ref() {
            vec![s.clone()]
        } else {
            vec![]
        };
        Ok(s)
    }

    async fn cleanup(&self, _device_manager: &RwLock<DeviceManager>) -> Result<()> {
        // TODO: Clean up EphemeralVolume
        warn!(sl!(), "Cleaning up EphemeralVolume is still unimplemented.");
        Ok(())
    }

    fn get_device_id(&self) -> Result<Option<String>> {
        Ok(None)
    }
}

pub(crate) fn is_ephemeral_volume(m: &oci::Mount) -> bool {
    get_mount_type(m).as_str() == KATA_EPHEMERAL_VOLUME_TYPE
}

#[cfg(test)]
mod tests {
    use super::*;
    use kata_types::mount::DEFAULT_KATA_GUEST_SANDBOX_DIR;

    #[test]
    fn test_guest_size_option() {
        const MIB: u64 = 1 << 20;

        // A sizeLimit of 128Mi in a VM of 512 MiB.
        assert_eq!(
            guest_size_option(Some(128 * MIB), 512),
            Some("size=134217728".to_string())
        );
        assert_eq!(
            guest_size_option(Some(256 * MIB - 1), 512),
            Some(format!("size={}", 256 * MIB - 1))
        );

        // Not below the guest's default: the pod's memory limit and its
        // overhead, the node's memory, a sizeLimit the guest cannot hold.
        assert_eq!(guest_size_option(Some(256 * MIB), 512), None);
        assert_eq!(guest_size_option(Some(642 * MIB), 512), None);
        assert_eq!(guest_size_option(Some(1 << 40), 512), None);

        // Not a size: no tmpfs, a tmpfs without a size, an unknown VM.
        assert_eq!(guest_size_option(None, 512), None);
        assert_eq!(guest_size_option(Some(0), 512), None);
        assert_eq!(guest_size_option(Some(MIB), 0), None);
    }

    #[test]
    fn test_host_tmpfs_size_of_a_directory_on_a_disk() {
        // /var/tmp is on a disk where /tmp may be a tmpfs.
        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        let on_tmpfs = statfs(dir.path()).unwrap().filesystem_type() == TMPFS_MAGIC;

        assert_eq!(host_tmpfs_size(dir.path()).is_some(), on_tmpfs);
        assert_eq!(host_tmpfs_size(Path::new("/nonexistent/volume")), None);
    }

    #[test]
    fn test_ephemeral_volume_uses_guest_sandbox_path() {
        let source = tempfile::tempdir().unwrap();
        let mut mount = oci::Mount::default();
        mount.set_source(Some(source.path().to_path_buf()));

        let volume = EphemeralVolume::new(&mount, 2048).unwrap();
        let expected = Path::new(DEFAULT_KATA_GUEST_SANDBOX_DIR)
            .join(KATA_EPHEMERAL_VOLUME_TYPE)
            .join(source.path().file_name().unwrap());

        let mounts = volume.get_volume_mount().unwrap();
        assert_eq!(mounts[0].source(), &Some(expected.clone()));

        let storages = volume.get_storage().unwrap();
        assert_eq!(
            storages[0].mount_point,
            expected.to_string_lossy().into_owned()
        );
    }
}
