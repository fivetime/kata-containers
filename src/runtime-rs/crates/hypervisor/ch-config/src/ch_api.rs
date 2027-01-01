// Copyright (c) 2022-2023 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0

use crate::{
    DeviceConfig, DiskConfig, FsConfig, NetConfig, VmConfig, VmInfo, VmResize, VsockConfig,
};
use anyhow::{anyhow, Context, Result};
use api_client::simple_api_full_command_with_fds_and_response;

use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;
use std::os::{fd::RawFd, unix::net::UnixStream};
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::task;

/// Type alias for the serialized API socket shared across callers.
///
/// All Cloud Hypervisor HTTP API calls share a single `UnixStream`. Because
/// the CH API uses HTTP/1.1 over a Unix domain socket without pipelining,
/// concurrent requests on the same stream corrupt the response framing.
/// Wrapping the socket in a `Mutex` ensures only one request-response cycle
/// is in flight at a time.
///
/// It is shared with the task that waits for the response: a caller that
/// stops waiting leaves the lock with that task.
pub type ApiSocket = Arc<Mutex<Option<UnixStream>>>;

/// Execute a CH API command while holding the API socket lock.
///
/// Acquires the mutex, clones the socket, and runs the blocking HTTP
/// request-response in `spawn_blocking`. The mutex guard is held until
/// the blocking task completes, ensuring no concurrent API calls.
async fn api_command(
    api_socket: &ApiSocket,
    method: &'static str,
    endpoint: &'static str,
    body: Option<String>,
    fds: Option<Vec<RawFd>>,
) -> Result<Option<String>> {
    let guard = api_socket.clone().lock_owned().await;
    let mut socket = guard
        .as_ref()
        .ok_or_else(|| anyhow!("missing api socket"))?
        .try_clone()
        .context("clone api socket")?;

    let result = task::spawn_blocking(move || -> Result<Option<String>> {
        // Released when the response was read, also if nobody waits for it.
        let _guard = guard;
        let response = simple_api_full_command_with_fds_and_response(
            &mut socket,
            method,
            endpoint,
            body.as_deref(),
            fds.as_deref().unwrap_or_default(),
        )
        .map_err(|e| anyhow!(e))?;
        Ok(response)
    })
    .await?;

    result
}

/// A command on a connection of its own, for a call that lasts as long as
/// a live migration (Nova Kata, ADR-052): the shared connection stays free.
async fn api_command_on(
    api_socket_path: &str,
    method: &'static str,
    endpoint: &'static str,
    body: Option<String>,
) -> Result<Option<String>> {
    let path = api_socket_path.to_string();
    task::spawn_blocking(move || -> Result<Option<String>> {
        let mut socket =
            UnixStream::connect(&path).with_context(|| format!("connect to {path}"))?;
        simple_api_full_command_with_fds_and_response(
            &mut socket,
            method,
            endpoint,
            body.as_deref(),
            &[],
        )
        .map_err(|e| anyhow!(e))
    })
    .await?
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmSendMigrationData {
    pub destination_url: String,
    /// The downtime to aim for: the VM is stopped for the last copy once it
    /// is expected to fit.
    pub downtime_ms: NonZeroU64,
    /// How long the copies may take to get there, and whether the migration
    /// is cancelled then ("Cancel") or completes anyway ("Ignore").
    pub timeout_s: NonZeroU64,
    pub timeout_strategy: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmReceiveMigrationData {
    pub receiver_url: String,
}

pub async fn cloud_hypervisor_vm_send_migration_on(
    api_socket_path: &str,
    data: VmSendMigrationData,
) -> Result<Option<String>> {
    let body = serde_json::to_string(&data)?;
    api_command_on(api_socket_path, "PUT", "vm.send-migration", Some(body)).await
}

pub async fn cloud_hypervisor_vm_receive_migration_on(
    api_socket_path: &str,
    data: VmReceiveMigrationData,
) -> Result<Option<String>> {
    let body = serde_json::to_string(&data)?;
    api_command_on(api_socket_path, "PUT", "vm.receive-migration", Some(body)).await
}

pub async fn cloud_hypervisor_vm_pause_on(api_socket_path: &str) -> Result<Option<String>> {
    api_command_on(api_socket_path, "PUT", "vm.pause", None).await
}

pub async fn cloud_hypervisor_vm_resume_on(api_socket_path: &str) -> Result<Option<String>> {
    api_command_on(api_socket_path, "PUT", "vm.resume", None).await
}

/// Refused when no migration is under way.
pub async fn cloud_hypervisor_vm_cancel_migration_on(
    api_socket_path: &str,
) -> Result<Option<String>> {
    api_command_on(api_socket_path, "PUT", "vm.cancel-migration", None).await
}

pub async fn cloud_hypervisor_vm_info_on(api_socket_path: &str) -> Result<VmInfo> {
    let response = api_command_on(api_socket_path, "GET", "vm.info", None).await?;
    let vm_info = response.ok_or(anyhow!("failed to get vminfo"))?;
    serde_json::from_str(&vm_info).with_context(|| format!("failed to serde {vm_info}"))
}

pub async fn cloud_hypervisor_vmm_ping(api_socket: &ApiSocket) -> Result<Option<String>> {
    api_command(api_socket, "GET", "vmm.ping", None, None).await
}

pub async fn cloud_hypervisor_vmm_shutdown(api_socket: &ApiSocket) -> Result<Option<String>> {
    api_command(api_socket, "PUT", "vmm.shutdown", None, None).await
}

pub async fn cloud_hypervisor_vm_create(
    api_socket: &ApiSocket,
    cfg: VmConfig,
) -> Result<Option<String>> {
    let body = serde_json::to_string_pretty(&cfg)?;
    api_command(api_socket, "PUT", "vm.create", Some(body), None).await
}

pub async fn cloud_hypervisor_vm_start(api_socket: &ApiSocket) -> Result<Option<String>> {
    api_command(api_socket, "PUT", "vm.boot", None, None).await
}

pub async fn cloud_hypervisor_vm_pause(api_socket: &ApiSocket) -> Result<Option<String>> {
    api_command(api_socket, "PUT", "vm.pause", None, None).await
}

pub async fn cloud_hypervisor_vm_resume(api_socket: &ApiSocket) -> Result<Option<String>> {
    api_command(api_socket, "PUT", "vm.resume", None, None).await
}

#[derive(Clone, Deserialize, Serialize, Default, Debug)]
pub struct VmSnapshotConfig {
    pub destination_url: String,
}

#[derive(Clone, Deserialize, Serialize, Default, Debug)]
pub struct RestoreConfig {
    pub source_url: String,
}

pub async fn cloud_hypervisor_vm_snapshot(
    api_socket: &ApiSocket,
    cfg: VmSnapshotConfig,
) -> Result<Option<String>> {
    let body = serde_json::to_string(&cfg)?;
    api_command(api_socket, "PUT", "vm.snapshot", Some(body), None).await
}

pub async fn cloud_hypervisor_vm_restore(
    api_socket: &ApiSocket,
    cfg: RestoreConfig,
) -> Result<Option<String>> {
    let body = serde_json::to_string(&cfg)?;
    api_command(api_socket, "PUT", "vm.restore", Some(body), None).await
}

#[allow(dead_code)]
pub async fn cloud_hypervisor_vm_stop(api_socket: &ApiSocket) -> Result<Option<String>> {
    api_command(api_socket, "PUT", "vm.shutdown", None, None).await
}

#[derive(Deserialize, Debug)]
pub struct PciDeviceInfo {
    pub id: String,
    pub bdf: String,
}

#[derive(Clone, Deserialize, Serialize, Default, Debug)]
pub struct VmRemoveDeviceData {
    #[serde(default)]
    pub id: String,
}

pub async fn cloud_hypervisor_vm_blockdev_add(
    api_socket: &ApiSocket,
    blk_config: DiskConfig,
) -> Result<Option<String>> {
    let body = serde_json::to_string(&blk_config)?;
    api_command(api_socket, "PUT", "vm.add-disk", Some(body), None).await
}

#[derive(Clone, Deserialize, Serialize, Default, Debug)]
pub struct VmResizeDiskData {
    pub id: String,
    pub desired_size: u64,
}

/// Tell the VM the size one of its disks has now, in bytes.
pub async fn cloud_hypervisor_vm_resize_disk(
    api_socket: &ApiSocket,
    resize_data: VmResizeDiskData,
) -> Result<Option<String>> {
    let body = serde_json::to_string(&resize_data)?;
    api_command(api_socket, "PUT", "vm.resize-disk", Some(body), None).await
}

pub async fn cloud_hypervisor_vm_netdev_add(
    api_socket: &ApiSocket,
    net_config: NetConfig,
) -> Result<Option<String>> {
    let body = serde_json::to_string(&net_config)?;
    api_command(api_socket, "PUT", "vm.add-net", Some(body), None).await
}

pub async fn cloud_hypervisor_vm_netdev_add_with_fds(
    api_socket: &ApiSocket,
    net_config: NetConfig,
    request_fds: Vec<RawFd>,
) -> Result<Option<String>> {
    let body = serde_json::to_string(&net_config)?;
    api_command(
        api_socket,
        "PUT",
        "vm.add-net",
        Some(body),
        Some(request_fds),
    )
    .await
}

pub async fn cloud_hypervisor_vm_device_add(
    api_socket: &ApiSocket,
    device_config: DeviceConfig,
) -> Result<Option<String>> {
    let body = serde_json::to_string(&device_config)?;
    api_command(api_socket, "PUT", "vm.add-device", Some(body), None).await
}

#[allow(dead_code)]
pub async fn cloud_hypervisor_vm_device_remove(
    api_socket: &ApiSocket,
    device_data: VmRemoveDeviceData,
) -> Result<Option<String>> {
    let body = serde_json::to_string(&device_data)?;
    api_command(api_socket, "PUT", "vm.remove-device", Some(body), None).await
}

pub async fn cloud_hypervisor_vm_fs_add(
    api_socket: &ApiSocket,
    fs_config: FsConfig,
) -> Result<Option<String>> {
    let body = serde_json::to_string(&fs_config)?;
    api_command(api_socket, "PUT", "vm.add-fs", Some(body), None).await
}

pub async fn cloud_hypervisor_vm_vsock_add(
    api_socket: &ApiSocket,
    vsock_config: VsockConfig,
) -> Result<Option<String>> {
    let body = serde_json::to_string(&vsock_config)?;
    api_command(api_socket, "PUT", "vm.add-vsock", Some(body), None).await
}

pub async fn cloud_hypervisor_vm_info(api_socket: &ApiSocket) -> Result<VmInfo> {
    let response = api_command(api_socket, "GET", "vm.info", None, None).await?;
    let vm_info = response.ok_or(anyhow!("failed to get vminfo"))?;
    serde_json::from_str(&vm_info).with_context(|| format!("failed to serde {vm_info}"))
}

pub async fn cloud_hypervisor_vm_resize(
    api_socket: &ApiSocket,
    vmresize: VmResize,
) -> Result<Option<String>> {
    let body = serde_json::to_string(&vmresize)?;
    api_command(api_socket, "PUT", "vm.resize", Some(body), None).await
}
