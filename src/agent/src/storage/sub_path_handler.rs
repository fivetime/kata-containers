// Copyright (c) 2026 fivetime
//
// SPDX-License-Identifier: Apache-2.0
//

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use kata_types::device::DRIVER_VOLUME_SUB_PATH_TYPE;
use kata_types::mount::{StorageDevice, KATA_VOLUME_SUB_PATH};
use nix::errno::Errno;
use nix::mount::{umount2, MntFlags};
use protocols::agent::Storage;
use safe_path::{PinnedPathBuf, ScopedDirBuilder};
use tracing::instrument;

use crate::storage::{common_storage_handler, StorageContext, StorageHandler};

/// Binds a directory or file inside a volume that is already mounted.
///
/// What the volume holds is the containers' doing: a component of the path
/// can be a link to anywhere in the guest. The path is resolved within the
/// volume and held open, and the bind is made from what is held.
#[derive(Debug)]
pub struct SubPathHandler {}

#[async_trait::async_trait]
impl StorageHandler for SubPathHandler {
    #[instrument]
    fn driver_types(&self) -> &[&str] {
        &[DRIVER_VOLUME_SUB_PATH_TYPE]
    }

    #[instrument]
    async fn create_device(
        &self,
        mut storage: Storage,
        ctx: &mut StorageContext,
    ) -> Result<Arc<dyn StorageDevice>> {
        let sub_path = sub_path_of(&storage.driver_options)?;
        let pinned = pin_sub_path(Path::new(&storage.source), Path::new(sub_path))
            .with_context(|| format!("sub path {sub_path:?} of volume {}", storage.source))?;

        storage.source = pinned.as_path().display().to_string();
        storage.options = vec!["bind".to_string()];
        let path = common_storage_handler(ctx.logger, &storage)?;

        Ok(Arc::new(SubPath { path }))
    }
}

#[derive(Debug)]
struct SubPath {
    path: String,
}

impl StorageDevice for SubPath {
    fn path(&self) -> Option<&str> {
        Some(&self.path)
    }

    /// Nothing here may look at what is mounted: the volume can be an export
    /// whose server is gone, which would hold up the agent for good.
    fn cleanup(&self) -> Result<()> {
        match umount2(
            self.path.as_str(),
            MntFlags::MNT_DETACH | MntFlags::UMOUNT_NOFOLLOW,
        ) {
            // Not mounted, or not there.
            Err(Errno::EINVAL) | Err(Errno::ENOENT) => {}
            result => result.with_context(|| format!("unmount {}", self.path))?,
        }
        let _ = fs::remove_dir(&self.path);
        Ok(())
    }
}

/// Hold open what `sub_path` is in `volume`, making the directories that are
/// not there. They get the mode of the directory they are made in, so whoever
/// may write to the volume may write to them.
fn pin_sub_path(volume: &Path, sub_path: &Path) -> Result<PinnedPathBuf> {
    if sub_path
        .components()
        .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(anyhow!("it must be a relative path without '..'"));
    }

    let mut resolved = PathBuf::new();
    let mut pinned = PinnedPathBuf::new(volume, &resolved)?;
    for component in sub_path.components() {
        resolved.push(component);
        pinned = match PinnedPathBuf::new(volume, &resolved) {
            Ok(existing) => existing,
            Err(_) => {
                let mode = pinned.metadata()?.permissions().mode() & 0o7777;
                let dir = ScopedDirBuilder::new(volume)?.create(&resolved)?;
                fs::set_permissions(dir.as_path(), fs::Permissions::from_mode(mode))?;
                dir
            }
        };
    }
    Ok(pinned)
}

fn sub_path_of(driver_options: &[String]) -> Result<&str> {
    // Whoever wrote the path may have put a '=' in it.
    driver_options
        .iter()
        .filter_map(|option| option.split_once('='))
        .find_map(|(key, value)| (key == KATA_VOLUME_SUB_PATH).then_some(value))
        .ok_or_else(|| anyhow!("storage names no {KATA_VOLUME_SUB_PATH}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt};
    use tempfile::tempdir;
    use test_utils::skip_if_not_root;

    fn volume() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o2777)).unwrap();
        dir
    }

    fn same(pinned: &PinnedPathBuf, path: &Path) -> bool {
        let (a, b) = (pinned.metadata().unwrap(), fs::metadata(path).unwrap());
        (a.dev(), a.ino()) == (b.dev(), b.ino())
    }

    #[test]
    fn test_the_sub_path_of_a_storage() {
        let options = |sub_path: &str| vec![format!("{KATA_VOLUME_SUB_PATH}={sub_path}")];
        assert_eq!(sub_path_of(&options("a/b")).unwrap(), "a/b");
        assert_eq!(sub_path_of(&options("day=1/x=")).unwrap(), "day=1/x=");
        assert!(sub_path_of(&["other=a".to_string()]).is_err());
    }

    #[test]
    fn test_cleanup_leaves_the_volume() {
        skip_if_not_root!();
        let (volume, at) = (volume(), tempdir().unwrap());
        fs::write(volume.path().join("kept"), "x").unwrap();
        let path = at.path().join("mount");
        fs::create_dir(&path).unwrap();
        nix::mount::mount(
            Some(volume.path()),
            &path,
            None::<&str>,
            nix::mount::MsFlags::MS_BIND,
            None::<&str>,
        )
        .unwrap();
        // Busy, as when its server does not answer.
        let _open = fs::File::open(path.join("kept")).unwrap();
        let device = SubPath {
            path: path.display().to_string(),
        };
        device.cleanup().unwrap();
        assert!(!path.exists());
        assert!(volume.path().join("kept").exists());
        device.cleanup().unwrap();
    }

    #[test]
    fn test_missing_directories_are_made_with_the_mode_of_their_parent() {
        let dir = volume();
        let pinned = pin_sub_path(dir.path(), Path::new("a/b")).unwrap();
        assert!(same(&pinned, &dir.path().join("a/b")));
        for made in ["a", "a/b"] {
            let mode = fs::metadata(dir.path().join(made)).unwrap().mode();
            assert_eq!(mode & 0o7777, 0o2777, "{made}");
        }

        // Not the mode of the root: the volume can be a directory below it.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        pin_sub_path(dir.path(), Path::new("a/c")).unwrap();
        let mode = fs::metadata(dir.path().join("a/c")).unwrap().mode();
        assert_eq!(mode & 0o7777, 0o2777);
    }

    #[test]
    fn test_what_is_there_is_left_as_it_is() {
        let dir = volume();
        fs::create_dir(dir.path().join("d")).unwrap();
        fs::set_permissions(dir.path().join("d"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(dir.path().join("d/file"), "x").unwrap();

        pin_sub_path(dir.path(), Path::new("d")).unwrap();
        let pinned = pin_sub_path(dir.path(), Path::new("d/file")).unwrap();
        assert!(pinned.metadata().unwrap().is_file());
        assert_eq!(
            fs::metadata(dir.path().join("d")).unwrap().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn test_links_do_not_lead_out_of_the_volume() {
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), "x").unwrap();
        let dir = volume();
        symlink(outside.path(), dir.path().join("link")).unwrap();
        symlink("../../../../../../etc", dir.path().join("up")).unwrap();

        // A link is resolved with the volume as the root. Whatever that
        // gives, it is not what the link names outside.
        for sub_path in ["link", "link/secret", "up", "up/passwd"] {
            if let Ok(pinned) = pin_sub_path(dir.path(), Path::new(sub_path)) {
                assert!(
                    pinned
                        .target()
                        .starts_with(dir.path().canonicalize().unwrap()),
                    "{sub_path}: {:?}",
                    pinned.target()
                );
            }
        }
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1);

        fs::create_dir(dir.path().join("real")).unwrap();
        symlink("real", dir.path().join("inside")).unwrap();
        let pinned = pin_sub_path(dir.path(), Path::new("inside")).unwrap();
        assert!(same(&pinned, &dir.path().join("real")));
    }

    #[test]
    fn test_paths_that_are_refused() {
        let dir = volume();
        for sub_path in ["/etc", "../x", "a/../../x"] {
            assert!(pin_sub_path(dir.path(), Path::new(sub_path)).is_err());
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
