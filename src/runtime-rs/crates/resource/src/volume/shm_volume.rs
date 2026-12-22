// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use std::path::PathBuf;

use super::Volume;
use anyhow::Result;
use async_trait::async_trait;
use hypervisor::device::device_manager::DeviceManager;
use kata_sys_util::mount::{get_mount_path, get_mount_type};
use kata_types::mount::{kata_guest_sandbox_dir, KATA_EPHEMERAL_VOLUME_TYPE, SHM_DEVICE, SHM_DIR};
use oci_spec::runtime as oci;
use tokio::sync::RwLock;

#[derive(Debug)]
pub(crate) struct ShmVolume {
    mount: oci::Mount,
}

impl ShmVolume {
    pub(crate) fn new(m: &oci::Mount) -> Result<Self> {
        let mut mount = oci::Mount::default();
        mount.set_destination(m.destination().clone());
        mount.set_typ(Some("bind".to_string()));
        mount.set_source(Some(PathBuf::from(kata_guest_sandbox_dir()).join(SHM_DIR)));
        mount.set_options(Some(vec!["rbind".to_string()]));

        Ok(Self { mount })
    }
}

#[async_trait]
impl Volume for ShmVolume {
    fn get_volume_mount(&self) -> anyhow::Result<Vec<oci::Mount>> {
        Ok(vec![self.mount.clone()])
    }

    fn get_storage(&self) -> Result<Vec<agent::Storage>> {
        Ok(vec![])
    }

    async fn cleanup(&self, _device_manager: &RwLock<DeviceManager>) -> Result<()> {
        // No cleanup is required for ShmVolume because it is a mount in guest which
        // does not require explicit unmounting or deletion in host side.
        Ok(())
    }

    fn get_device_id(&self) -> Result<Option<String>> {
        Ok(None)
    }
}

/// Whether the container gets the sandbox's shm as its /dev/shm.
///
/// A tmpfs is the container's own: it is mounted in the guest as the spec
/// has it, with its size. That is what `docker run --shm-size` asks for.
pub(crate) fn is_shm_volume(m: &oci::Mount) -> bool {
    let mount_type = get_mount_type(m);

    get_mount_path(&Some(m.destination().clone())).as_str() == SHM_DEVICE
        && mount_type.as_str() != KATA_EPHEMERAL_VOLUME_TYPE
        && mount_type.as_str() != "tmpfs"
}

#[cfg(test)]
mod tests {
    use super::*;
    use kata_types::mount::DEFAULT_KATA_GUEST_SANDBOX_DIR;

    #[test]
    fn test_shm_volume_uses_guest_sandbox_path() {
        let mut mount = oci::Mount::default();
        mount.set_destination(PathBuf::from(SHM_DEVICE));

        let volume = ShmVolume::new(&mount).unwrap();
        let mounts = volume.get_volume_mount().unwrap();

        assert_eq!(
            mounts[0].source(),
            &Some(PathBuf::from(DEFAULT_KATA_GUEST_SANDBOX_DIR).join(SHM_DIR))
        );
    }

    fn shm_mount(mount_type: Option<&str>, source: &str) -> oci::Mount {
        let mut mount = oci::Mount::default();
        mount.set_destination(PathBuf::from(SHM_DEVICE));
        mount.set_typ(mount_type.map(String::from));
        mount.set_source(Some(PathBuf::from(source)));
        mount
    }

    #[test]
    fn test_is_shm_volume() {
        // What a CRI runtime gives every container of a sandbox.
        assert!(is_shm_volume(&shm_mount(Some("bind"), "/run/sandbox/shm")));
        assert!(is_shm_volume(&shm_mount(None, "/run/sandbox/shm")));

        // The container's own, of the size it asked for.
        let mut own = shm_mount(Some("tmpfs"), "shm");
        own.set_options(Some(vec!["size=134217728".to_string()]));
        assert!(!is_shm_volume(&own));

        assert!(!is_shm_volume(&shm_mount(
            Some(KATA_EPHEMERAL_VOLUME_TYPE),
            "/run/sandbox/shm"
        )));

        let mut elsewhere = shm_mount(Some("bind"), "/run/sandbox/shm");
        elsewhere.set_destination(PathBuf::from("/dev/shm2"));
        assert!(!is_shm_volume(&elsewhere));
    }
}
