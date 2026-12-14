// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

// This defines the handlers corresponding to the url when a request is sent to destined url,
// the handler function should be invoked, and the corresponding data will be in the response

use crate::shim_metrics::get_shim_metrics;
use agent::{ResizeVolumeRequest, UpdateStorageTlsRequest};
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use common::Sandbox;
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, Method, Request, Response, StatusCode, Uri};
use std::{str, sync::Arc};
use url::form_urlencoded;

use shim_interface::shim_mgmt::{
    AGENT_POLICY_URL, AGENT_URL, DIRECT_VOLUME_PATH_KEY, DIRECT_VOLUME_RESIZE_URL,
    DIRECT_VOLUME_STATS_URL, IP6_TABLE_URL, IP_TABLE_URL, METRICS_URL, STORAGE_TLS_URL,
};

// main router for response, this works as a multiplexer on
// http arrival which invokes the corresponding handler function
pub(crate) async fn handler_mux(
    sandbox: Arc<dyn Sandbox>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>> {
    info!(
        sl!(),
        "mgmt-svr(mux): recv req, method: {}, uri: {}",
        req.method(),
        req.uri().path()
    );
    match (req.method(), req.uri().path()) {
        (&Method::GET, AGENT_URL) => agent_url_handler(sandbox, req).await,
        (&Method::PUT, IP_TABLE_URL) | (&Method::GET, IP_TABLE_URL) => {
            ip_table_handler(sandbox, req).await
        }
        (&Method::PUT, IP6_TABLE_URL) | (&Method::GET, IP6_TABLE_URL) => {
            ipv6_table_handler(sandbox, req).await
        }
        (&Method::POST, DIRECT_VOLUME_STATS_URL) => direct_volume_stats_handler(sandbox, req).await,
        (&Method::POST, DIRECT_VOLUME_RESIZE_URL) => {
            direct_volume_resize_handler(sandbox, req).await
        }
        (&Method::POST, STORAGE_TLS_URL) => storage_tls_handler(sandbox, req).await,
        (&Method::GET, METRICS_URL) => metrics_url_handler(sandbox, req).await,
        (&Method::PUT, AGENT_POLICY_URL) => set_agent_policy_handler(sandbox, req).await,
        _ => Ok(not_found(req).await),
    }
}

// url not found
async fn not_found(_req: Request<Incoming>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Full::new(Bytes::from("URL NOT FOUND")))
        .unwrap()
}

// returns the url for agent
async fn agent_url_handler(
    sandbox: Arc<dyn Sandbox>,
    _req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>> {
    let agent_sock = sandbox
        .agent_sock()
        .await
        .unwrap_or_else(|_| String::from(""));
    Ok(Response::new(Full::new(Bytes::from(agent_sock))))
}

/// the ipv4 handler of iptable operation
async fn ip_table_handler(
    sandbox: Arc<dyn Sandbox>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>> {
    generic_ip_table_handler(sandbox, req, false).await
}

/// the ipv6 handler of iptable operation
async fn ipv6_table_handler(
    sandbox: Arc<dyn Sandbox>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>> {
    generic_ip_table_handler(sandbox, req, true).await
}

/// the generic iptable handler, for both ipv4 and ipv6
/// this requires iptables-series binaries to be inside guest rootfs
async fn generic_ip_table_handler(
    sandbox: Arc<dyn Sandbox>,
    req: Request<Incoming>,
    is_ipv6: bool,
) -> Result<Response<Full<Bytes>>> {
    info!(sl!(), "handler: iptable  ipv6?: {}", is_ipv6);
    match *req.method() {
        Method::GET => match sandbox.get_iptables(is_ipv6).await {
            Ok(data) => {
                let body = Full::new(Bytes::from(data));
                Response::builder().body(body).map_err(|e| anyhow!(e))
            }
            _ => Err(anyhow!("Failed to get iptable")),
        },

        Method::PUT => {
            let data = req.into_body().collect().await?.to_bytes();
            match sandbox.set_iptables(is_ipv6, data.to_vec()).await {
                Ok(resp_data) => Response::builder()
                    .body(Full::new(Bytes::from(resp_data)))
                    .map_err(|e| anyhow!(e)),
                _ => Err(anyhow!("Failed to set iptable")),
            }
        }

        _ => Err(anyhow!("IP Tables only takes PUT and GET")),
    }
}

/// The volume a request names in its query.
fn volume_path(uri: &Uri) -> Result<String> {
    // A request over a socket has only a path and a query, not a whole URL.
    form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .find(|(key, _)| key == DIRECT_VOLUME_PATH_KEY)
        .map(|(_, path)| path.into_owned())
        .context("shim-mgmt: volume path key not found in request params")
}

async fn direct_volume_stats_handler(
    sandbox: Arc<dyn Sandbox>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>> {
    let volume_path = volume_path(req.uri())?;
    match sandbox.direct_volume_stats(&volume_path).await {
        Ok(stats) => Ok(Response::new(Full::new(Bytes::from(stats)))),
        Err(e) => Ok(Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Full::new(Bytes::from(format!(
                "Failed to get volume stats: {e:#}"
            ))))?),
    }
}

async fn direct_volume_resize_handler(
    sandbox: Arc<dyn Sandbox>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>> {
    let body = req.into_body().collect().await?.to_bytes();

    // unserialize json body into resizeRequest struct
    let resize_req: ResizeVolumeRequest =
        serde_json::from_slice(&body).context("shim-mgmt: deserialize resizeRequest failed")?;
    let result = sandbox.direct_volume_resize(resize_req).await;

    match result {
        Ok(_) => Ok(Response::new(Full::new(Bytes::from("")))),
        // Said to the caller, who is the one waiting for the size.
        Err(e) => Ok(Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Full::new(Bytes::from(format!(
                "Failed to resize volume: {e:#}"
            ))))?),
    }
}

// A new certificate for the sandbox's storage, from whoever issued the one
// it was started with.
async fn storage_tls_handler(
    sandbox: Arc<dyn Sandbox>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>> {
    let body = req.into_body().collect().await?.to_bytes();
    let update: UpdateStorageTlsRequest = serde_json::from_slice(&body)
        .context("shim-mgmt: deserialize UpdateStorageTlsRequest failed")?;

    match sandbox.update_storage_tls(update).await {
        Ok(_) => Ok(Response::new(Full::new(Bytes::from("")))),
        // Said to the caller, who has to know that the old one stays.
        Err(e) => Ok(Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Full::new(Bytes::from(format!(
                "Failed to update the storage TLS client: {e:#}"
            ))))?),
    }
}

// returns the url for metrics
async fn metrics_url_handler(
    sandbox: Arc<dyn Sandbox>,
    _req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>> {
    // get metrics from agent, hypervisor, and shim
    let agent_metrics = sandbox.agent_metrics().await.unwrap_or_default();
    let hypervisor_metrics = sandbox.hypervisor_metrics().await.unwrap_or_default();
    let shim_metrics = get_shim_metrics().unwrap_or_default();

    Ok(Response::new(Full::new(Bytes::from(format!(
        "{agent_metrics}{hypervisor_metrics}{shim_metrics}"
    )))))
}

/// The set agent policy handler, for setting agent policy
async fn set_agent_policy_handler(
    sandbox: Arc<dyn Sandbox>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>> {
    match *req.method() {
        Method::PUT => {
            let data = req.into_body().collect().await?.to_bytes();
            let policy: &str = str::from_utf8(&data)?;
            sandbox
                .set_policy(policy)
                .await
                .context("set agent policy handler failed")?;
            Ok(Response::new(Full::new(Bytes::from(""))))
        }
        _ => Err(anyhow!("Set agent policy only takes PUT method")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_volume_path() {
        let path = |uri: &str| volume_path(&uri.parse().unwrap()).ok();
        // As it comes over the socket, and as a whole URL.
        for start in ["", "http://shim"] {
            assert_eq!(
                path(&format!(
                    "{start}/direct-volume/stats?a=b&path=%2Fa%20b%2Fc%3D1"
                ))
                .as_deref(),
                Some("/a b/c=1")
            );
            assert_eq!(path(&format!("{start}/direct-volume/stats")), None);
        }
    }
}
