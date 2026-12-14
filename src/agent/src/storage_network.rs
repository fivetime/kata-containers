// Copyright (c) 2026 fivetime
//
// SPDX-License-Identifier: Apache-2.0
//

//! The network the guest reaches file servers through.
//!
//! An interface whose name starts with [`STORAGE_INTERFACE_PREFIX`] is the
//! platform's and not the pod's. It goes into a network namespace of its own,
//! where nothing but the filesystems the agent mounts uses it: the containers
//! get the files and neither the interface nor a way to the server.

use std::fs::File;
use std::os::fd::AsRawFd;

use anyhow::{anyhow, Context, Result};
use kata_types::mount::STORAGE_INTERFACE_PREFIX;
use nix::sched::{setns, unshare, CloneFlags};
use protocols::types::{Interface, Route};

use tokio::time::{Duration, Instant};

use crate::netlink::Handle;

#[derive(Debug)]
pub struct StorageNetwork {
    /// Holds the namespace: nothing else does while nothing is mounted.
    netns: File,
    rtnl: Handle,
    /// Where the filesystems reached through it are mounted.
    pub mounts: Vec<String>,
    mount_deadline: Option<Instant>,
    /// Does the TLS handshakes of the mounts, as the client it was given.
    pub tls_client: Option<std::process::Child>,
}

impl Drop for StorageNetwork {
    fn drop(&mut self) {
        self.stop_tls_client();
    }
}

pub fn is_storage_interface(name: &str) -> bool {
    name.starts_with(STORAGE_INTERFACE_PREFIX)
}

/// The routes of the pod's interfaces, and those of the storage network's.
pub fn split_routes(routes: Vec<Route>) -> (Vec<Route>, Vec<Route>) {
    routes
        .into_iter()
        .partition(|route| !is_storage_interface(&route.device))
}

impl StorageNetwork {
    pub async fn new() -> Result<Self> {
        let runtime = tokio::runtime::Handle::current();
        // On a thread that ends with the job: one of the runtime's would take
        // the namespace along to whatever it runs next.
        let network = run_on_thread(move || {
            unshare(CloneFlags::CLONE_NEWNET).context("make a network namespace")?;
            let netns = File::open("/proc/thread-self/ns/net").context("open the namespace")?;
            // A netlink socket stays in the namespace it was opened in.
            let _guard = runtime.enter();
            let rtnl = Handle::new()?;
            Ok(StorageNetwork {
                netns,
                rtnl,
                mounts: vec![],
                mount_deadline: None,
                tls_client: None,
            })
        })
        .await?;
        network.rtnl.handle_localhost().await?;
        Ok(network)
    }

    /// Take the interface out of the pod's network and set it up here.
    pub async fn adopt_interface(&mut self, pod: &Handle, interface: &Interface) -> Result<()> {
        pod.move_link(&interface.hwAddr, self.netns.as_raw_fd())
            .await
            .with_context(|| format!("move {} to the storage network", interface.name))?;
        self.rtnl.update_interface(interface).await
    }

    pub async fn update_routes(&mut self, routes: Vec<Route>) -> Result<()> {
        self.rtnl.update_routes(routes).await
    }

    /// When the mounts are to be done: `limit` from when the first was begun.
    pub fn mount_deadline(&mut self, limit: Duration) -> Instant {
        *self
            .mount_deadline
            .get_or_insert_with(|| Instant::now() + limit)
    }

    pub fn stop_tls_client(&mut self) {
        if let Some(mut client) = self.tls_client.take() {
            let _ = client.kill();
            let _ = client.wait();
        }
    }

    pub fn netns(&self) -> Result<File> {
        self.netns.try_clone().context("duplicate the namespace")
    }
}

/// Run `job` in the network namespace `netns`, in the mount namespace of the
/// agent.
pub async fn run_in_netns<T, F>(netns: File, job: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    run_on_thread(move || {
        setns(&netns, CloneFlags::CLONE_NEWNET).context("enter the storage network")?;
        job()
    })
    .await
}

async fn run_on_thread<T, F>(job: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("storage-net".to_string())
        .spawn(move || {
            let _ = tx.send(job());
        })
        .context("start a thread")?;
    rx.await
        .map_err(|_| anyhow!("the storage network thread died"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_utils::skip_if_not_root;

    fn route(device: &str) -> Route {
        Route {
            device: device.to_string(),
            dest: "192.0.2.0/24".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn test_split_routes() {
        let (pod, storage) =
            split_routes(vec![route("eth0"), route("kata-stor0"), route("kata-x")]);
        let names = |routes: &[Route]| {
            routes
                .iter()
                .map(|r| r.device.clone())
                .collect::<Vec<String>>()
        };
        assert_eq!(names(&pod), ["eth0", "kata-x"]);
        assert_eq!(names(&storage), ["kata-stor0"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_interface_leaves_the_pod_network() {
        skip_if_not_root!();
        // The pod's network, so that the host's own is left alone.
        let pod = StorageNetwork::new().await.unwrap();
        pod.rtnl.add_dummy("eth1", "02:00:00:00:00:07").await;

        let mut storage = StorageNetwork::new().await.unwrap();
        let interface = Interface {
            name: "kata-stor0".to_string(),
            hwAddr: "02:00:00:00:00:07".to_string(),
            mtu: 1400,
            IPAddresses: vec![protocols::types::IPAddress {
                address: "192.0.2.7".to_string(),
                mask: "24".to_string(),
                ..Default::default()
            }]
            .into(),
            ..Default::default()
        };
        storage
            .adopt_interface(&pod.rtnl, &interface)
            .await
            .unwrap();

        let names = |list: Vec<Interface>| list.into_iter().map(|i| i.name).collect::<Vec<_>>();
        assert_eq!(names(pod.rtnl.list_interfaces().await.unwrap()), ["lo"]);
        let there = storage.rtnl.list_interfaces().await.unwrap();
        let moved = there.iter().find(|i| i.name == "kata-stor0").unwrap();
        assert_eq!(moved.mtu, 1400);
        assert!(moved.IPAddresses.iter().any(|a| a.address == "192.0.2.7"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_the_agent_stays_in_its_network() {
        skip_if_not_root!();
        let here = || std::fs::read_link("/proc/thread-self/ns/net").unwrap();
        let before = here();
        let storage = StorageNetwork::new().await.unwrap();
        let inside = run_in_netns(storage.netns().unwrap(), move || Ok(here()))
            .await
            .unwrap();
        assert_ne!(inside, before);
        assert_eq!(
            std::fs::read_link("/proc/thread-self/ns/net").unwrap(),
            before
        );
    }
}
