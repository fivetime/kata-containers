// Copyright (c) 2026 fivetime
//
// SPDX-License-Identifier: Apache-2.0
//

//! `volumeMounts.subPath` of a direct volume, as kubelet hands it over.
//!
//! Kubelet resolves the sub path on the host, in the directory where the CSI
//! driver has published the volume, and gives the container a bind mount of
//! what it finds there:
//!
//! ```text
//! <pods>/<uid>/volume-subpaths/<volume>/<container>/<index>
//!     bound to <pods>/<uid>/volumes/kubernetes.io~csi/<volume>/mount/<sub path>
//! ```
//!
//! A direct volume is not mounted there. Kubelet makes the directory on the
//! host all the same, and shared like any other mount it would take what the
//! container means to write to its volume. So such a mount has to be
//! recognised, and the sub path be resolved in the guest.
//!
//! The name of the bind mount does not say what the sub path is. The mount
//! table does: it has the directory each mount is bound to.

use anyhow::{anyhow, Context, Result};

const SUB_PATHS_DIR: &str = "volume-subpaths";
const CSI_VOLUMES_DIR: &str = "volumes/kubernetes.io~csi";

/// A sub path mount of a CSI volume.
#[derive(Debug, PartialEq)]
pub(crate) struct KubeletSubPath {
    /// Where the volume is published, by which a direct volume is registered.
    pub volume_path: String,
}

impl KubeletSubPath {
    /// What `source` is, going by its name alone.
    pub(crate) fn parse(source: &str) -> Option<Self> {
        // <pods>/<uid>, volume-subpaths, <volume>, <container>, <index>
        let mut parts = source.rsplitn(5, '/');
        let index = parts.next()?;
        let container = parts.next()?;
        let volume = parts.next()?;
        if parts.next()? != SUB_PATHS_DIR
            || index.parse::<u32>().is_err()
            || container.is_empty()
            || volume.is_empty()
        {
            return None;
        }
        let pod_dir = parts.next()?;

        Some(Self {
            volume_path: format!("{pod_dir}/{CSI_VOLUMES_DIR}/{volume}/mount"),
        })
    }

    /// The sub path that `source` is bound to, relative to the volume.
    pub(crate) fn resolve(&self, source: &str) -> Result<String> {
        // Of this thread: the mounts are to be those it sees the source with.
        let mounts = std::fs::read("/proc/thread-self/mountinfo").context("read mountinfo")?;
        self.resolve_in(&String::from_utf8_lossy(&mounts), source)
    }

    fn resolve_in(&self, mountinfo: &str, source: &str) -> Result<String> {
        let mounts: Vec<Mount> = mountinfo.lines().filter_map(Mount::parse).collect();

        // Of those on the same mount point the last one is seen.
        let bound = mounts
            .iter()
            .rfind(|m| m.point == source)
            .ok_or_else(|| anyhow!("{source} is not a mount"))?;
        if bound.root.ends_with("//deleted") {
            return Err(anyhow!(
                "{source} is bound to {}, which is gone",
                bound.root
            ));
        }

        // The volume's directory, named like the root of a mount: by its path
        // in the file system it is on. The driver may have mounted one there.
        let (volume_fs, rest) = mounts
            .iter()
            .filter_map(|m| Some((m, below(&self.volume_path, &m.point)?)))
            .max_by_key(|(m, _)| m.point.len())
            .ok_or_else(|| anyhow!("{} is on no mount", self.volume_path))?;
        let volume_root = match (volume_fs.root.trim_end_matches('/'), rest) {
            ("", "") => "/".to_string(),
            (root, "") => root.to_string(),
            (root, rest) => format!("{root}/{rest}"),
        };

        below(&bound.root, &volume_root)
            .filter(|_| bound.device == volume_fs.device)
            .map(str::to_string)
            .ok_or_else(|| {
                anyhow!(
                    "{source} is bound to {}, not in {}",
                    bound.root,
                    self.volume_path
                )
            })
    }
}

/// What of a line of the mount table is needed here.
struct Mount {
    device: String,
    root: String,
    point: String,
}

impl Mount {
    fn parse(line: &str) -> Option<Self> {
        // ID, parent, major:minor, root, mount point, ...
        let mut fields = line.split(' ').skip(2);
        Some(Self {
            device: fields.next()?.to_string(),
            root: unescape(fields.next()?),
            point: unescape(fields.next()?),
        })
    }
}

/// The rest of `path` if it is `dir` or below it.
fn below<'a>(path: &'a str, dir: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(dir.trim_end_matches('/'))?;
    if rest.is_empty() {
        return Some(rest);
    }
    rest.strip_prefix('/')
}

/// Undo what the kernel does to blanks and backslashes: `\` and three octal
/// digits.
fn unescape(field: &str) -> String {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        let code = (first == b'\\')
            .then(|| tail.get(..3))
            .flatten()
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        match code {
            Some(code) => {
                out.push(code);
                rest = &tail[3..];
            }
            None => {
                out.push(first);
                rest = tail;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    const SOURCE: &str = "/var/lib/kubelet/pods/0d9c/volume-subpaths/pvc-1/db/0";

    #[test]
    fn test_the_name_of_a_sub_path_mount() {
        let sub = KubeletSubPath::parse(SOURCE).unwrap();
        assert_eq!(sub.volume_path, VOLUME);
    }

    #[rstest]
    #[case("/var/lib/kubelet/pods/0d9c/volumes/kubernetes.io~csi/pvc-1/mount")]
    #[case("/var/lib/kubelet/pods/0d9c/volume-subpaths/pvc-1/db")]
    #[case("/var/lib/kubelet/pods/0d9c/volume-subpaths/pvc-1/db/x")]
    #[case("/var/lib/kubelet/pods/0d9c/volume-subpaths/pvc-1/db/0/1")]
    #[case("volume-subpaths/pvc-1/db/0")]
    #[case("/data")]
    #[case("")]
    fn test_other_sources(#[case] source: &str) {
        assert_eq!(KubeletSubPath::parse(source), None);
    }

    const VOLUME: &str = "/var/lib/kubelet/pods/0d9c/volumes/kubernetes.io~csi/pvc-1/mount";

    #[rstest]
    // Nothing is mounted on the volume's directory. It is on the root file
    // system, on one of its own for kubelet, or on a directory of another.
    #[case(&[("8:2", "/", "/")], "8:2", &format!("{VOLUME}/data/pg"), Some("data/pg"))]
    #[case(
        &[("8:2", "/", "/"), ("8:3", "/", "/var/lib/kubelet")],
        "8:3", "/pods/0d9c/volumes/kubernetes.io~csi/pvc-1/mount/data", Some("data")
    )]
    #[case(
        &[("8:2", "/", "/"), ("8:3", "/k", "/var/lib/kubelet")],
        "8:3", "/k/pods/0d9c/volumes/kubernetes.io~csi/pvc-1/mount/data", Some("data")
    )]
    // The driver has mounted something there.
    #[case(&[("8:2", "/", "/"), ("252:0", "/", VOLUME)], "252:0", "/data", Some("data"))]
    #[case(&[("8:2", "/", "/"), ("0:50", "/vol", VOLUME)], "0:50", "/vol/data", Some("data"))]
    // All of it, and names with blanks and backslashes.
    #[case(&[("8:2", "/", "/")], "8:2", VOLUME, Some(""))]
    #[case(&[("8:2", "/", "/"), ("252:0", "/", VOLUME)], "252:0", "/", Some(""))]
    #[case(&[("252:0", "/", VOLUME)], "252:0", "/a\\040b\\134c", Some("a b\\c"))]
    // Another directory, one that begins alike, another file system, and one
    // that has been removed.
    #[case(&[("8:2", "/", "/")], "8:2", "/etc", None)]
    #[case(&[("8:2", "/", "/")], "8:2", &format!("{VOLUME}-2/data"), None)]
    #[case(&[("8:2", "/", "/"), ("252:0", "/", VOLUME)], "252:1", "/data", None)]
    #[case(&[("8:2", "/", "/"), ("252:0", "/", VOLUME)], "8:2", &format!("{VOLUME}/data"), None)]
    #[case(&[("8:2", "/", "/")], "8:2", &format!("{VOLUME}/data//deleted"), None)]
    fn test_what_it_is_bound_to(
        #[case] mounts: &[(&str, &str, &str)],
        #[case] device: &str,
        #[case] root: &str,
        #[case] expected: Option<&str>,
    ) {
        let mut table = String::new();
        // An earlier mount that the source hides, and a name that begins alike.
        for (device, root, point) in mounts.iter().copied().chain([
            ("8:2", "/earlier", SOURCE),
            (device, root, SOURCE),
            ("8:2", "/later", &format!("{SOURCE}0")),
        ]) {
            table += &format!("30 20 {device} {root} {point} rw shared:1 - ext4 /dev/x rw\n");
        }
        let got = KubeletSubPath::parse(SOURCE)
            .unwrap()
            .resolve_in(&table, SOURCE);
        assert_eq!(got.as_deref().ok(), expected, "{got:?}");
    }

    #[test]
    fn test_not_a_mount() {
        let sub = KubeletSubPath::parse(SOURCE).unwrap();
        assert!(sub.resolve_in("", SOURCE).is_err());
    }
}
