// Copyright (c) 2026 NVIDIA Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

//! Telling CRI-O that a container was OOM killed.
//!
//! The guest kernel enforces a container's memory limit, so the host cgroup a
//! CRI would normally watch stays quiet and the kill reaches the kubelet as a
//! plain non-zero exit. containerd is told by the shim's TaskOOM event. CRI-O
//! ignores that event for VM runtimes and instead stats a file named `oom` in
//! the bundle of any such container that exits non-zero, as the Go runtime has
//! written since kata-containers/runtime#2961.
//!
//! The bundles are collected here because the OOM events arrive on the
//! sandbox's watcher while the bundle a container was created with is the
//! container manager's to know.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use common::error::is_normal_oom_shutdown_error;
use common::message::{Action, Message};
use containerd_shim_protos::{events::task::TaskOOM, ttrpc};
use kata_types::annotations::crio;
use oci_spec::runtime as oci;
use tokio::sync::{mpsc::Sender, Mutex, RwLock};

const OOM_FILE_NAME: &str = "oom";

/// How long to leave the agent alone after it failed to give an OOM event.
pub const OOM_EVENT_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Whether `err`, of a request to the agent, tells that the connection to it is
/// gone. The connection of a sandbox is made once, so every later request fails
/// at once and in the same way.
pub fn agent_connection_lost(err: &anyhow::Error) -> bool {
    matches!(
        err.downcast_ref::<ttrpc::error::Error>(),
        Some(
            ttrpc::error::Error::LocalClosed
                | ttrpc::error::Error::RemoteClosed
                | ttrpc::error::Error::Eof
                | ttrpc::error::Error::Socket(_)
        )
    ) || is_normal_oom_shutdown_error(err)
}

/// The bundles of a sandbox's CRI-O containers.
#[derive(Default)]
pub struct CrioOomNotifier {
    bundles: RwLock<HashMap<String, PathBuf>>,
    // The containers whose OOM kill was published.
    published: Mutex<HashSet<String>>,
}

impl CrioOomNotifier {
    /// Remember where to leave word for `container_id`. Only CRI-O's own
    /// containers are tracked, so an OOM on anyone else's writes nothing.
    pub async fn track(&self, container_id: &str, bundle: &str, spec: &oci::Spec) {
        if !is_crio_managed(spec) {
            return;
        }

        self.bundles
            .write()
            .await
            .insert(container_id.to_string(), PathBuf::from(bundle));
    }

    /// Drop a container that never came up. CRI-O stats the file while
    /// reporting a status the container has already exited from, so this is
    /// the one case where a bundle can go before the sandbox does.
    pub async fn forget(&self, container_id: &str) {
        self.bundles.write().await.remove(container_id);
    }

    /// Tell the container manager, once, that `container_id` was OOM killed.
    /// The guest says so twice, by its event and with the exit of the
    /// container's init; whichever comes second returns when the event of the
    /// first is on its way, so that an exit sent after this follows it.
    pub async fn publish(&self, container_id: &str, sender: &Mutex<Sender<Message>>) -> Result<()> {
        let mut published = self.published.lock().await;
        if published.contains(container_id) {
            return Ok(());
        }
        warn!(sl!(), "send oom event for container {}", container_id);
        // CRI-O reads a file rather than the event below.
        self.notify(container_id).await;
        let event = TaskOOM {
            container_id: container_id.to_string(),
            ..Default::default()
        };
        let msg = Message::new(Action::Event(Arc::new(event)));
        let sender = sender.lock().await;
        sender.send(msg).await.context("send oom event")?;
        published.insert(container_id.to_string());
        Ok(())
    }

    /// Leave the file CRI-O reads once it sees the container exit.
    pub async fn notify(&self, container_id: &str) {
        let bundle = match self.bundles.read().await.get(container_id) {
            Some(bundle) => bundle.clone(),
            None => return,
        };

        let path = bundle.join(OOM_FILE_NAME);
        match tokio::fs::File::create(&path).await {
            Ok(_) => info!(
                sl!(),
                "wrote {} to notify CRI-O that {} was OOM killed",
                path.display(),
                container_id
            ),
            Err(e) => warn!(sl!(), "failed to write {}: {:?}", path.display(), e),
        }
    }
}

fn is_crio_managed(spec: &oci::Spec) -> bool {
    spec.annotations()
        .as_ref()
        .and_then(|annotations| annotations.get(crio::CONTAINER_TYPE_LABEL_KEY))
        .is_some_and(|typ| typ == crio::SANDBOX || typ == crio::CONTAINER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_agent_connection_lost_is_seen_through_the_context() {
        use ttrpc::error::Error;
        let lost = |err: Error| agent_connection_lost(&anyhow::Error::from(err).context("get"));
        assert!(lost(Error::LocalClosed));
        assert!(lost(Error::RemoteClosed));
        assert!(lost(Error::Eof));
        assert!(lost(Error::Socket("early eof".to_string())));
        assert!(lost(Error::Others("Broken pipe".to_string())));
        assert!(!lost(Error::Others("Receive packet timeout".to_string())));
        let internal = ttrpc::get_status(ttrpc::Code::INTERNAL, "");
        assert!(!lost(Error::RpcStatus(internal)));
    }

    fn spec_with_annotations(annotations: &[(&str, &str)]) -> oci::Spec {
        let mut spec = oci::Spec::default();
        spec.set_annotations(Some(
            annotations
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        ));
        spec
    }

    #[test]
    fn test_is_crio_managed() {
        assert!(is_crio_managed(&spec_with_annotations(&[(
            crio::CONTAINER_TYPE_LABEL_KEY,
            crio::CONTAINER,
        )])));
        assert!(is_crio_managed(&spec_with_annotations(&[(
            crio::CONTAINER_TYPE_LABEL_KEY,
            crio::SANDBOX,
        )])));

        // containerd's own container type key must not be mistaken for CRI-O's.
        assert!(!is_crio_managed(&spec_with_annotations(&[(
            kata_types::annotations::cri_containerd::CONTAINER_TYPE_LABEL_KEY,
            "container",
        )])));
        assert!(!is_crio_managed(&oci::Spec::default()));
    }

    #[tokio::test]
    async fn test_notify_writes_oom_file_for_tracked_container() {
        let bundle = tempfile::tempdir().unwrap();
        let notifier = CrioOomNotifier::default();
        let spec = spec_with_annotations(&[(crio::CONTAINER_TYPE_LABEL_KEY, crio::CONTAINER)]);

        notifier
            .track("cid", bundle.path().to_str().unwrap(), &spec)
            .await;
        notifier.notify("cid").await;

        assert!(bundle.path().join(OOM_FILE_NAME).exists());
    }

    #[tokio::test]
    async fn test_oom_is_published_once_for_each_container() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let sender = Mutex::new(tx);
        let notifier = CrioOomNotifier::default();
        for cid in ["a", "a", "b", "a"] {
            notifier.publish(cid, &sender).await.unwrap();
        }
        let mut published = vec![];
        while let Ok(msg) = rx.try_recv() {
            let Action::Event(event) = msg.action else {
                panic!("no event");
            };
            assert_eq!(event.r#type(), "/tasks/oom");
            published.push(event.value().unwrap());
        }
        assert_eq!(published.len(), 2);
        assert_ne!(published[0], published[1]);
    }

    #[tokio::test]
    async fn test_notify_is_silent_for_untracked_containers() {
        let bundle = tempfile::tempdir().unwrap();
        let notifier = CrioOomNotifier::default();

        // containerd's containers are never tracked, and one whose creation
        // failed is not written to either.
        notifier
            .track(
                "cid",
                bundle.path().to_str().unwrap(),
                &oci::Spec::default(),
            )
            .await;
        notifier.notify("cid").await;
        assert!(!bundle.path().join(OOM_FILE_NAME).exists());

        let spec = spec_with_annotations(&[(crio::CONTAINER_TYPE_LABEL_KEY, crio::CONTAINER)]);
        notifier
            .track("cid", bundle.path().to_str().unwrap(), &spec)
            .await;
        notifier.forget("cid").await;
        notifier.notify("cid").await;
        assert!(!bundle.path().join(OOM_FILE_NAME).exists());
    }
}
