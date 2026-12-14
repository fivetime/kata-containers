// Copyright (c) 2026 fivetime
//
// SPDX-License-Identifier: Apache-2.0
//

//! Growing a mounted filesystem after its block device has grown.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use nix::sys::stat::{major, minor};
use nix::sys::statfs::{fstatfs, EXT4_SUPER_MAGIC};
use tokio::time::{sleep, Instant};

// linux/ext4.h: _IOW('f', 16, __u64)
const EXT4_IOC_RESIZE_FS: libc::c_ulong = 0x4008_6610;

/// How long the guest may take to see the size the hypervisor announced.
const CAPACITY_TIMEOUT: Duration = Duration::from_secs(10);
const CAPACITY_POLL: Duration = Duration::from_millis(100);

fn device_size(sys_dir: &str) -> Result<u64> {
    let sectors = fs::read_to_string(format!("{sys_dir}/size"))
        .with_context(|| format!("read the size of {sys_dir}"))?;
    Ok(sectors.trim().parse::<u64>().context("parse sectors")? * 512)
}

/// The size in bytes the superblock of an ext4 filesystem gives.
fn ext4_size(device: &Path) -> Result<u64> {
    // struct ext4_super_block, 1024 bytes into the device.
    let mut sb = [0u8; 1024];
    File::open(device)
        .and_then(|f| f.read_exact_at(&mut sb, 1024))
        .with_context(|| format!("read the superblock of {device:?}"))?;
    let le32 = |at: usize| u32::from_le_bytes([sb[at], sb[at + 1], sb[at + 2], sb[at + 3]]);
    const INCOMPAT_64BIT: u32 = 0x80;

    let mut blocks = le32(0x4) as u64;
    if le32(0x60) & INCOMPAT_64BIT != 0 {
        blocks |= (le32(0x150) as u64) << 32;
    }
    1024u64
        .checked_shl(le32(0x18))
        .and_then(|block_size| blocks.checked_mul(block_size))
        .ok_or_else(|| anyhow!("the superblock of {device:?} makes no sense"))
}

/// Grow the ext4 filesystem of `device`, mounted at `mount_point`, if the
/// device is larger. A filesystem that fills its device is left alone: one
/// that cannot be grown is no reason to refuse it then.
pub async fn grow_to_device(mount_point: &Path, device: &Path) -> Result<()> {
    let rdev = fs::metadata(device)?.rdev();
    let available = device_size(&format!("/sys/dev/block/{}:{}", major(rdev), minor(rdev)))?;
    if ext4_size(device)? >= available {
        return Ok(());
    }
    grow_filesystem(mount_point, available).await
}

/// Grow the filesystem mounted at `mount_point` to the size of its device.
///
/// `size` is what the device has to have first, in bytes. The hypervisor
/// tells the guest, and the guest takes it up in its own time.
pub async fn grow_filesystem(mount_point: &Path, size: u64) -> Result<()> {
    let dir = File::open(mount_point).with_context(|| format!("open {mount_point:?}"))?;
    let dev = dir.metadata()?.dev();
    let sys_dir = format!("/sys/dev/block/{}:{}", major(dev), minor(dev));
    if !Path::new(&sys_dir).exists() {
        bail!("{mount_point:?} is not on a block device");
    }

    let deadline = Instant::now() + CAPACITY_TIMEOUT;
    let device_size = loop {
        let now = device_size(&sys_dir)?;
        if now >= size {
            break now;
        }
        if Instant::now() >= deadline {
            bail!("the device has {now} bytes, {size} are needed");
        }
        // A SCSI disk is asked again when told to. Other devices are told
        // by their driver and have no such file.
        let _ = fs::write(format!("{sys_dir}/device/rescan"), "1");
        sleep(CAPACITY_POLL).await;
    };

    let statfs = fstatfs(&dir).context("statfs")?;
    if statfs.filesystem_type() != EXT4_SUPER_MAGIC {
        bail!(
            "filesystem {:#x} cannot be grown here, only ext4",
            statfs.filesystem_type().0
        );
    }
    let blocks = device_size / statfs.block_size() as u64;
    tokio::task::spawn_blocking(move || {
        // SAFETY: the descriptor is open for the length of the call, and the
        // kernel reads one u64 from the pointer.
        let ret = unsafe {
            libc::ioctl(
                dir.as_raw_fd(),
                EXT4_IOC_RESIZE_FS as _,
                &blocks as *const u64,
            )
        };
        if ret < 0 {
            return Err(anyhow!(std::io::Error::last_os_error())
                .context(format!("grow the filesystem to {blocks} blocks")));
        }
        Ok(())
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use test_utils::skip_if_not_root;

    #[tokio::test]
    async fn test_not_on_a_block_device() {
        let err = grow_filesystem(Path::new("/proc"), 1).await.unwrap_err();
        assert!(format!("{err:#}").contains("not on a block device"));
    }

    fn run(cmd: &str, args: &[&str]) -> Option<String> {
        let out = Command::new(cmd).args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    #[tokio::test]
    async fn test_grow_a_mounted_ext4() {
        skip_if_not_root!();
        const MIB: u64 = 1024 * 1024;
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image");
        let mnt = dir.path().join("mnt");
        fs::create_dir(&mnt).unwrap();
        let f = File::create(&image).unwrap();
        f.set_len(64 * MIB).unwrap();
        let image = image.to_str().unwrap();
        let mnt_str = mnt.to_str().unwrap();
        run("mkfs.ext4", &["-q", "-F", image]).unwrap();
        let Some(loop_dev) = run("losetup", &["-f", "--show", image]) else {
            println!("INFO: skipping, no loop device here");
            return;
        };
        let mounted = run("mount", &[&loop_dev, mnt_str]).is_some();

        let result = async {
            if !mounted {
                bail!("mount failed");
            }
            let blocks = |p: &Path| nix::sys::statfs::statfs(p).unwrap().blocks();
            let before = blocks(&mnt);
            // Not grown yet: the size asked for is not there.
            let early = grow_filesystem(&mnt, 256 * MIB).await;
            f.set_len(256 * MIB)?;
            run("losetup", &["-c", &loop_dev]).context("losetup -c")?;
            grow_filesystem(&mnt, 256 * MIB).await?;
            let after = blocks(&mnt);
            // Asked again it is content with what is there.
            grow_filesystem(&mnt, 256 * MIB).await?;
            Ok((early.is_err(), before, after))
        }
        .await;

        run("umount", &[mnt_str]);
        run("losetup", &["-d", &loop_dev]);
        let (early_refused, before, after) = result.unwrap();
        assert!(early_refused);
        assert!(after > before * 3, "{} -> {}", before, after);
    }
}
