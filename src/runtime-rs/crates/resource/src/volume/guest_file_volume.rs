// Copyright (c) 2026 fivetime
//
// SPDX-License-Identifier: Apache-2.0
//

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent::Agent;
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use hypervisor::device::device_manager::DeviceManager;
use kata_sys_util::mount::{get_mount_path, get_mount_type};
use kata_types::mount::KATA_GUEST_FILES_DIR;
use oci_spec::runtime as oci;
use rand::RngExt;
use tokio::sync::RwLock;

use super::{
    share_fs_volume::{is_share_fs_volume, ShareFsVolume},
    utils::KATA_MOUNT_BIND_TYPE,
    Volume,
};

/// A host file the guest has its own copy of.
///
/// What a container writes to the file is kept in the guest's memory. Shared
/// with the host instead, the file is one the container can append to without
/// any limit on the host's disk.
pub(crate) struct GuestFileVolume {
    mount: oci::Mount,
}

impl GuestFileVolume {
    pub(crate) async fn new(m: &oci::Mount, cid: &str, agent: &Arc<dyn Agent>) -> Result<Self> {
        let source = get_mount_path(m.source());
        let guest_path = guest_path(cid, m.destination())?;
        ShareFsVolume::copy_file_to_guest(Path::new(&source), &guest_path, agent)
            .await
            .context("copy file to guest")?;

        let mut mount = m.clone();
        mount.set_typ(Some(KATA_MOUNT_BIND_TYPE.to_string()));
        mount.set_source(Some(PathBuf::from(guest_path)));

        Ok(Self { mount })
    }
}

/// A path of this container's own: containers of one pod each get a copy.
fn guest_path(cid: &str, destination: &Path) -> Result<String> {
    let name = destination
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("mount destination {destination:?} has no file name"))?;

    Ok(format!(
        "{KATA_GUEST_FILES_DIR}{cid}-{:016x}-{name}",
        rand::rng().random::<u64>()
    ))
}

/// Whether the mount is of a regular file that would be shared with write
/// access to it.
pub(crate) fn is_writable_file(m: &oci::Mount, read_only: bool) -> bool {
    !read_only
        && get_mount_type(m) == KATA_MOUNT_BIND_TYPE
        && is_share_fs_volume(m)
        && std::fs::metadata(get_mount_path(m.source())).is_ok_and(|meta| meta.is_file())
}

#[async_trait]
impl Volume for GuestFileVolume {
    fn get_volume_mount(&self) -> Result<Vec<oci::Mount>> {
        Ok(vec![self.mount.clone()])
    }

    fn get_storage(&self) -> Result<Vec<agent::Storage>> {
        Ok(vec![])
    }

    fn get_device_id(&self) -> Result<Option<String>> {
        Ok(None)
    }

    async fn cleanup(&self, _device_manager: &RwLock<DeviceManager>) -> Result<()> {
        // The agent has no request to remove a file; the copy goes with the VM.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mount(source: &Path, typ: &str) -> oci::Mount {
        let mut m = oci::Mount::default();
        m.set_source(Some(source.to_path_buf()));
        m.set_destination(PathBuf::from("/etc/resolv.conf"));
        m.set_typ(Some(typ.to_string()));
        m
    }

    #[test]
    fn test_is_writable_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("resolv.conf");
        std::fs::write(&file, "nameserver 10.0.0.1\n").unwrap();

        assert!(is_writable_file(&mount(&file, "bind"), false));
        // Read-only the host can share it: there is nothing to bound, and
        // the container sees the file change.
        assert!(!is_writable_file(&mount(&file, "bind"), true));
        assert!(!is_writable_file(&mount(dir.path(), "bind"), false));
        assert!(!is_writable_file(&mount(&file, "tmpfs"), false));
        assert!(!is_writable_file(
            &mount(Path::new("/nonexistent"), "bind"),
            false
        ));
    }

    #[test]
    fn test_guest_path() {
        let path = guest_path("cid", Path::new("/etc/resolv.conf")).unwrap();
        assert!(path.starts_with("/run/kata-containers/sandbox/files/cid-"));
        assert!(path.ends_with("-resolv.conf"));
        assert_ne!(
            path,
            guest_path("cid", Path::new("/etc/resolv.conf")).unwrap()
        );
        assert!(guest_path("cid", Path::new("/")).is_err());
    }
}
