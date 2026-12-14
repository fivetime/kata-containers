// Copyright (c) 2026 fivetime
//
// SPDX-License-Identifier: Apache-2.0
//

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use kata_sys_util::mount::parse_mount_options;
use kata_types::device::DRIVER_NFS_TYPE;
use kata_types::mount::StorageDevice;
use nix::mount::{umount2, MntFlags, MsFlags};
use nix::unistd::Gid;
use protocols::agent::Storage;
use slog::Logger;
use tokio::sync::Mutex;
use tokio::time::{timeout, timeout_at};
use tracing::instrument;

use crate::mount::baremount;
use crate::sandbox::Sandbox;
use crate::storage::{new_device, StorageContext, StorageHandler, MODE_SETGID};
use crate::storage_network::{run_in_netns, StorageNetwork};

/// What the server tells the clients of its exports apart by. The kernel's
/// own choice is the host name, and pods may share theirs.
const CLIENT_ID_PATH: &str = "/sys/module/nfs/parameters/nfs4_unique_id";

/// The kernel takes 63 characters, one less than a sandbox id has.
const CLIENT_ID_LEN: usize = 63;

/// An unreachable server holds a mount for minutes. The runtime waits 30
/// seconds for the sandbox, and is to get the reason within them, however many
/// exports there are.
const MOUNT_TIMEOUT: Duration = Duration::from_secs(25);

/// A server may say it has granted an address access before it acts on it.
const REFUSED_FOR: Duration = Duration::from_secs(20);
const MOUNT_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// Unmounting writes out what the pod left in the page cache. A server that
/// is gone cannot take it, and must not hold up the end of the pod.
const UNMOUNT_TIMEOUT: Duration = Duration::from_secs(4);

/// Does the TLS handshakes the kernel asks for, for `xprtsec=` mounts.
const TLS_CLIENT: &str = "/usr/sbin/tlshd";

/// Where the client certificate of the sandbox is kept: in the guest's
/// memory, and in no container.
const TLS_DIR: &str = "/run/kata-containers/storage-tls";

/// In `Storage.driver_options`, each followed by `=` and a PEM.
const TLS_CA_FILE: &str = "ca.pem";
const TLS_CERT_FILE: &str = "cert.pem";
const TLS_CA: &str = "tls.ca";
const TLS_CERT: &str = "tls.cert";
const TLS_KEY: &str = "tls.key";

/// The certificate the guest is to present to the servers of its exports.
struct TlsIdentity {
    ca: String,
    cert: String,
    key: String,
}

impl TlsIdentity {
    /// None if the options name no certificate.
    fn from_options(options: &[String]) -> Result<Option<Self>> {
        let get = |name: &str| {
            options
                .iter()
                .find_map(|option| option.strip_prefix(name)?.strip_prefix('='))
                .map(str::to_string)
        };
        match (get(TLS_CA), get(TLS_CERT), get(TLS_KEY)) {
            (None, None, None) => Ok(None),
            (Some(ca), Some(cert), Some(key)) => Ok(Some(Self { ca, cert, key })),
            _ => Err(anyhow!(
                "a TLS client needs all of {TLS_CA}, {TLS_CERT} and {TLS_KEY}"
            )),
        }
    }

    /// Start the handshake daemon in the network namespace of the caller,
    /// which is where the kernel asks for the handshakes of its mounts.
    fn start(&self, dir: &Path) -> Result<Child> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .context("make the directory of the TLS client")?;
        let put = |name: &str, content: &str| put_private(dir, name, content);
        let ca = put(TLS_CA_FILE, &self.ca)?;
        let cert = put(TLS_CERT_FILE, &self.cert)?;
        let key = put("key.pem", &self.key)?;
        let config = put(
            "tlshd.conf",
            &format!(
                "[debug]\nloglevel=0\ntls=0\nnl=0\n\
                 [authenticate.client]\nx509.truststore={}\n\
                 x509.certificate={}\nx509.private_key={}\n",
                ca.display(),
                cert.display(),
                key.display()
            ),
        )?;
        Command::new(TLS_CLIENT)
            .arg("-s")
            .arg("-c")
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("start {TLS_CLIENT}"))
    }
}

/// A file only the agent reads, there whole or not at all: the handshake
/// daemon reads these anew for every handshake, and a mount whose handshake
/// was refused once does not come back.
fn put_private(dir: &Path, name: &str, content: &str) -> Result<PathBuf> {
    let path = dir.join(name);
    let partial = dir.join(format!(".{name}.new"));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&partial)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    fs::rename(&partial, &path)?;
    Ok(path)
}

fn replace_tls_files(dir: &Path, cert: &str, ca: &str) -> Result<()> {
    for (name, content) in [(TLS_CERT_FILE, cert), (TLS_CA_FILE, ca)] {
        if content.is_empty() {
            continue;
        }
        if !content.contains("-----BEGIN CERTIFICATE-----") {
            return Err(anyhow!("{name}: not a PEM certificate"));
        }
        if content.contains("PRIVATE KEY") {
            return Err(anyhow!("{name}: a key is not taken here"));
        }
        put_private(dir, name, content).with_context(|| format!("replace {name}"))?;
    }
    Ok(())
}

/// Give the sandbox's TLS client a new certificate for the key it has, or a
/// new authority to believe the server by. Connections that stand are not
/// touched; the next handshake uses what is here.
pub async fn update_tls(sandbox: &Arc<Mutex<Sandbox>>, cert: &str, ca: &str) -> Result<()> {
    let sandbox = sandbox.lock().await;
    let started = sandbox
        .storage_network
        .as_ref()
        .is_some_and(|network| network.tls_client.is_some());
    if !started {
        return Err(anyhow!("the sandbox has no TLS client for its storage"));
    }
    replace_tls_files(Path::new(TLS_DIR), cert, ca)
}

/// Mounts an NFS export over the storage network of the sandbox.
#[derive(Debug)]
pub struct NfsHandler {}

#[async_trait::async_trait]
impl StorageHandler for NfsHandler {
    #[instrument]
    fn driver_types(&self) -> &[&str] {
        &[DRIVER_NFS_TYPE]
    }

    // Not the storage: its options may hold a private key.
    #[instrument(skip(storage))]
    async fn create_device(
        &self,
        mut storage: Storage,
        ctx: &mut StorageContext,
    ) -> Result<Arc<dyn StorageDevice>> {
        let identity = TlsIdentity::from_options(&storage.driver_options)?;
        storage.driver_options.clear();
        let (netns, deadline, client_id) = {
            let mut sandbox = ctx.sandbox.lock().await;
            let client_id = sandbox.id.clone();
            let network = sandbox
                .storage_network
                .as_mut()
                .ok_or_else(|| anyhow!("no storage network to mount an NFS export over"))?;
            if let (Some(identity), None) = (identity, network.tls_client.as_ref()) {
                // The mounts wait for it: they are retried while refused.
                let client =
                    run_in_netns(network.netns()?, move || identity.start(Path::new(TLS_DIR)))
                        .await
                        .context("could not start the TLS client")?;
                network.tls_client = Some(client);
            }
            (
                network.netns()?,
                network.mount_deadline(MOUNT_TIMEOUT),
                client_id,
            )
        };

        let mount_point = storage.mount_point.clone();
        let fs_group = storage.fs_group.as_ref().map(|group| group.group_id);
        let logger = ctx.logger.clone();
        let job = run_in_netns(netns, move || {
            mount_export(&logger, &storage, &client_id)?;
            if let Some(gid) = fs_group {
                // The server may well refuse: it need not let root be root.
                // What the export allows is then all the pod gets.
                if let Err(err) = apply_fs_group(Path::new(&storage.mount_point), gid) {
                    warn!(logger, "could not apply fsGroup to an NFS export: {err:#}");
                }
            }
            Ok(())
        });
        timeout_at(deadline, job)
            .await
            .map_err(|_| anyhow!("no answer within {MOUNT_TIMEOUT:?}"))
            .and_then(|result| result)
            .context("could not mount the NFS export")?;

        if let Some(network) = ctx.sandbox.lock().await.storage_network.as_mut() {
            network.mounts.push(mount_point);
        }

        // It outlives the containers; see unmount_exports.
        new_device("".to_string())
    }
}

fn mount_export(logger: &Logger, storage: &Storage, client_id: &str) -> Result<()> {
    if !client_id.is_empty() {
        let client_id: String = client_id.chars().take(CLIENT_ID_LEN).collect();
        fs::write(CLIENT_ID_PATH, client_id).context("name the NFS client")?;
    }
    let mount_point = Path::new(&storage.mount_point);
    fs::create_dir_all(mount_point).context("make the mount point")?;
    let (flags, options) = parse_mount_options(&storage.options)?;
    retry(REFUSED_FOR, MOUNT_RETRY_INTERVAL, || {
        baremount(
            Path::new(&storage.source),
            mount_point,
            &storage.fstype,
            // Others write to it too, and not only from within this guest.
            flags | MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            &options,
            logger,
        )
    })
}

fn retry<F: FnMut() -> Result<()>>(limit: Duration, interval: Duration, mut job: F) -> Result<()> {
    let start = Instant::now();
    loop {
        match job() {
            Err(_) if start.elapsed() + interval < limit => std::thread::sleep(interval),
            result => return result,
        }
    }
}

/// Only the root: the files belong to every pod that has the export.
fn apply_fs_group(path: &Path, gid: u32) -> Result<()> {
    nix::unistd::chown(path, None, Some(Gid::from_raw(gid)))?;
    let meta = fs::metadata(path)?;
    let mut permissions = meta.permissions();
    permissions.set_mode(meta.mode() | MODE_SETGID | 0o070);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

/// Unmount the exports, the containers being gone. That puts what they wrote
/// on the server, and lets the server forget this client and its locks now
/// rather than when its lease runs out.
pub async fn unmount_exports(logger: &Logger, network: &mut StorageNetwork) {
    let mounts = std::mem::take(&mut network.mounts);
    if mounts.is_empty() {
        network.stop_tls_client();
        return;
    }
    let netns = match network.netns() {
        Ok(netns) => netns,
        Err(err) => {
            warn!(logger, "could not unmount NFS exports: {err:#}");
            return;
        }
    };
    let job_logger = logger.clone();
    let job = run_in_netns(netns, move || {
        for mount_point in mounts {
            if let Err(err) = umount2(mount_point.as_str(), MntFlags::empty()) {
                warn!(job_logger, "could not unmount {mount_point}: {err}");
            }
        }
        Ok(())
    });
    match timeout(UNMOUNT_TIMEOUT, job).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => warn!(logger, "could not unmount NFS exports: {err:#}"),
        Err(_) => warn!(logger, "gave up unmounting NFS exports"),
    }
    network.stop_tls_client();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::Sandbox;
    use tempfile::tempdir;
    use test_utils::skip_if_not_root;
    use tokio::sync::Mutex;

    #[tokio::test]
    async fn test_refused_without_a_storage_network() {
        skip_if_not_root!();
        let logger = slog::Logger::root(slog::Discard, o!());
        let sandbox = Arc::new(Mutex::new(Sandbox::new(&logger).unwrap()));
        let cid = None;
        let mut ctx = StorageContext {
            cid: &cid,
            is_pod_sandbox: false,
            logger: &logger,
            sandbox: &sandbox,
        };
        let dir = tempdir().unwrap();
        let mount_point = dir.path().join("export");
        let storage = Storage {
            driver: DRIVER_NFS_TYPE.to_string(),
            source: "192.0.2.1:/export".to_string(),
            fstype: "nfs4".to_string(),
            mount_point: mount_point.display().to_string(),
            ..Default::default()
        };
        let err = NfsHandler {}
            .create_device(storage, &mut ctx)
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(err.to_string().contains("no storage network"), "{}", err);
        assert!(!mount_point.exists());
    }

    #[test]
    fn test_tls_identity_from_options() {
        let options = |names: &[&str]| -> Vec<String> {
            names
                .iter()
                .map(|name| format!("{name}=PEM of {name}"))
                .collect()
        };
        assert!(TlsIdentity::from_options(&[]).unwrap().is_none());
        assert!(TlsIdentity::from_options(&["other=1".to_string()])
            .unwrap()
            .is_none());
        let identity = TlsIdentity::from_options(&options(&[TLS_KEY, TLS_CA, TLS_CERT]))
            .unwrap()
            .unwrap();
        assert_eq!(identity.ca, "PEM of tls.ca");
        assert_eq!(identity.cert, "PEM of tls.cert");
        assert_eq!(identity.key, "PEM of tls.key");
        // A certificate without its key is a mistake, not plain NFS.
        assert!(TlsIdentity::from_options(&options(&[TLS_CA, TLS_CERT])).is_err());
    }

    #[test]
    fn test_tls_identity_files_are_private() {
        let dir = tempdir().unwrap();
        let identity = TlsIdentity {
            ca: "CA".to_string(),
            cert: "CERT".to_string(),
            key: "KEY".to_string(),
        };
        let home = dir.path().join("tls");
        // No such program here: the files are written before it is started.
        let _ = identity.start(&home).map(|mut child| child.kill());
        assert_eq!(fs::metadata(&home).unwrap().mode() & 0o777, 0o700);
        let key = home.join("key.pem");
        assert_eq!(fs::read_to_string(&key).unwrap(), "KEY");
        assert_eq!(fs::metadata(&key).unwrap().mode() & 0o777, 0o600);
        let config = fs::read_to_string(home.join("tlshd.conf")).unwrap();
        assert!(config.contains(&format!("x509.private_key={}", key.display())));
        assert!(config.contains("[authenticate.client]"));
    }

    #[test]
    fn test_replace_tls_files() {
        let dir = tempdir().unwrap();
        let read = |name: &str| fs::read_to_string(dir.path().join(name)).unwrap();
        let pem = |what: &str| format!("-----BEGIN CERTIFICATE-----\n{what}\n");
        put_private(dir.path(), TLS_CERT_FILE, &pem("old")).unwrap();
        put_private(dir.path(), TLS_CA_FILE, &pem("old ca")).unwrap();
        put_private(dir.path(), "key.pem", "KEY").unwrap();

        // Only what is given is replaced, and the key never.
        replace_tls_files(dir.path(), &pem("new"), "").unwrap();
        assert_eq!(read(TLS_CERT_FILE), pem("new"));
        assert_eq!(read(TLS_CA_FILE), pem("old ca"));
        assert_eq!(read("key.pem"), "KEY");
        let cert = dir.path().join(TLS_CERT_FILE);
        assert_eq!(fs::metadata(&cert).unwrap().mode() & 0o777, 0o600);
        // Nothing half written is left beside them.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);

        replace_tls_files(dir.path(), "", &pem("new ca")).unwrap();
        assert_eq!(read(TLS_CA_FILE), pem("new ca"));

        // What is not a certificate leaves the one there in place.
        assert!(replace_tls_files(dir.path(), "junk", "").is_err());
        let key = "-----BEGIN CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n";
        assert!(replace_tls_files(dir.path(), key, "").is_err());
        assert_eq!(read(TLS_CERT_FILE), pem("new"));
    }

    #[test]
    fn test_retry() {
        let (limit, interval) = (Duration::from_millis(200), Duration::from_millis(20));
        let mut calls = 0;
        let refused_twice = || {
            calls += 1;
            if calls < 3 {
                return Err(anyhow!("EACCES"));
            }
            Ok(())
        };
        retry(limit, interval, refused_twice).unwrap();
        assert_eq!(calls, 3);

        let start = Instant::now();
        assert!(retry(limit, interval, || Err(anyhow!("EACCES"))).is_err());
        assert!(start.elapsed() < 2 * limit);
    }

    #[test]
    fn test_fs_group_is_for_the_root_only() {
        skip_if_not_root!();
        let dir = tempdir().unwrap();
        let file = dir.path().join("theirs");
        fs::write(&file, "x").unwrap();
        apply_fs_group(dir.path(), 4321).unwrap();
        let root = fs::metadata(dir.path()).unwrap();
        assert_eq!(root.gid(), 4321);
        assert_eq!(root.mode() & 0o2070, 0o2070);
        assert_ne!(fs::metadata(&file).unwrap().gid(), 4321);
    }
}
