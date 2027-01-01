// Copyright 2027 Kata Containers fork contributors
//
// SPDX-License-Identifier: Apache-2.0
//

//! Port forwarding into the pod.
//!
//! The host connects to a vsock port of the agent, once for each forwarded
//! connection, and says which TCP port it wants. The agent connects to that
//! port on the loopback address, which is the pod's own, and carries the bytes
//! both ways. It connects to nothing else, so that a forwarded connection
//! reaches the pod and no further.
//!
//! The host sends eight bytes: "KPF1", the port in network byte order, and two
//! bytes that are zero. The agent answers with four: "KPF" and a status. The
//! bytes of the connection follow a status of zero.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use tokio_vsock::SockAddr::Vsock;
use tokio_vsock::VsockListener;

const MAGIC: &[u8; 4] = b"KPF1";
const REQUEST_LEN: usize = 8;

const CONNECTED: u8 = 0;
const BAD_REQUEST: u8 = 1;
const REFUSED: u8 = 2;
const BUSY: u8 = 3;

/// The connections of one pod at a time. More are answered with BUSY.
const MAX_CONNECTIONS: usize = 256;
/// For the request to come, and for the pod's port to accept.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// A connection that carries nothing for this long is closed. The container
/// engine closes an idle stream after four hours by default.
const IDLE_TIMEOUT: Duration = Duration::from_secs(4 * 3600);
/// How long the pod may be silent after the host has said all it has to say.
/// The container engine closes a second after its client has.
const HOST_CLOSED_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the host may be silent after the pod has closed.
const POD_CLOSED_TIMEOUT: Duration = Duration::from_secs(60);

const BUFFER_SIZE: usize = 32 * 1024;

// Convenience function to obtain the scope logger.
fn sl() -> slog::Logger {
    slog_scope::logger().new(o!("subsystem" => "port_forward"))
}

pub(crate) async fn start_listen(port: u32) -> Result<()> {
    info!(sl(), "start listening on port {}", port);
    let mut listener = VsockListener::bind(libc::VMADDR_CID_ANY, port)?;
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    tokio::spawn(async move {
        loop {
            let (mut stream, peer) = match listener.accept().await {
                Ok((stream, Vsock(peer))) => (stream, peer),
                Ok(_) => continue,
                Err(err) => {
                    warn!(sl(), "failed to accept a connection: {:?}", err);
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            // A process of the pod may reach this port too, where the guest's
            // kernel has the vsock loopback. It gets no connection, and takes
            // none of the host's.
            if !is_host(peer.cid()) {
                warn!(sl(), "connection from CID {} is not the host's", peer.cid());
                continue;
            }
            let slot = slots.clone().try_acquire_owned();
            tokio::spawn(async move {
                match slot {
                    Ok(_slot) => {
                        if let Err(err) = serve(stream).await {
                            info!(sl(), "connection ended: {:#}", err);
                        }
                    }
                    Err(_) => {
                        warn!(sl(), "{} connections are open already", MAX_CONNECTIONS);
                        let answer = reply(BUSY);
                        let _ = timeout(HANDSHAKE_TIMEOUT, stream.write_all(&answer)).await;
                    }
                }
            });
        }
    });
    Ok(())
}

fn is_host(cid: u32) -> bool {
    cid == libc::VMADDR_CID_HOST
}

fn reply(status: u8) -> [u8; 4] {
    [b'K', b'P', b'F', status]
}

/// The port a request asks for.
fn parse_request(request: &[u8; REQUEST_LEN]) -> Option<u16> {
    if &request[..4] != MAGIC || request[6] != 0 || request[7] != 0 {
        return None;
    }
    let port = u16::from_be_bytes([request[4], request[5]]);
    (port != 0).then_some(port)
}

async fn serve<S>(mut host: S) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut request = [0u8; REQUEST_LEN];
    timeout(HANDSHAKE_TIMEOUT, host.read_exact(&mut request))
        .await
        .context("the request did not come in time")?
        .context("read the request")?;
    let Some(port) = parse_request(&request) else {
        let _ = host.write_all(&reply(BAD_REQUEST)).await;
        return Err(anyhow!("the request {:?} is none", request));
    };
    let pod = match connect(port).await {
        Ok(pod) => pod,
        Err(err) => {
            let _ = host.write_all(&reply(REFUSED)).await;
            return Err(err);
        }
    };
    host.write_all(&reply(CONNECTED))
        .await
        .context("answer the request")?;
    relay(
        host,
        pod,
        IDLE_TIMEOUT,
        HOST_CLOSED_TIMEOUT,
        POD_CLOSED_TIMEOUT,
    )
    .await
}

/// Connects to a port of the pod on its loopback address.
async fn connect(port: u16) -> Result<TcpStream> {
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    if let Ok(Ok(pod)) = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(v4)).await {
        return Ok(pod);
    }
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(v6))
        .await
        .with_context(|| format!("port {port} of the pod did not accept in time"))?
        .with_context(|| format!("connect to port {port} of the pod"))
}

/// Carries the bytes both ways until both sides have closed. Each way goes on
/// while the other waits for its reader.
async fn relay<H, P>(
    host: H,
    pod: P,
    idle: Duration,
    host_closed: Duration,
    pod_closed: Duration,
) -> Result<()>
where
    H: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
{
    let (from_host, to_host) = tokio::io::split(host);
    let (from_pod, to_pod) = tokio::io::split(pod);
    let carried = Arc::new(AtomicU64::new(0));
    let to_the_pod = carry(from_host, to_pod, carried.clone());
    let to_the_host = carry(from_pod, to_host, carried.clone());
    tokio::pin!(to_the_pod);
    tokio::pin!(to_the_host);
    let mut host_open = true;
    let mut pod_open = true;

    while host_open || pod_open {
        let patience = match (host_open, pod_open) {
            (true, true) => idle,
            (false, _) => host_closed,
            (true, false) => pod_closed,
        };
        let before = carried.load(Ordering::Relaxed);
        tokio::select! {
            done = &mut to_the_pod, if host_open => {
                done.context("carry to the pod")?;
                host_open = false;
            }
            done = &mut to_the_host, if pod_open => {
                done.context("carry to the host")?;
                pod_open = false;
            }
            _ = sleep(patience) => {
                if carried.load(Ordering::Relaxed) == before {
                    return Err(anyhow!("nothing was carried for {:?}", patience));
                }
            }
        }
    }
    Ok(())
}

/// Carries what one side sends to the other, and closes the other for writing
/// when the first has said all it has to say.
async fn carry<R, W>(mut from: R, mut to: W, carried: Arc<AtomicU64>) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; BUFFER_SIZE];
    loop {
        let read = from.read(&mut buffer).await?;
        if read == 0 {
            let _ = to.shutdown().await;
            return Ok(());
        }
        to.write_all(&buffer[..read]).await?;
        carried.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;
    use tokio::net::TcpListener;

    fn request(port: u16) -> [u8; REQUEST_LEN] {
        let port = port.to_be_bytes();
        [b'K', b'P', b'F', b'1', port[0], port[1], 0, 0]
    }

    #[test]
    fn port_forward_takes_the_port_of_a_request() {
        assert_eq!(parse_request(&request(8443)), Some(8443));
        assert_eq!(parse_request(&request(0)), None);
        assert_eq!(parse_request(b"KPF2\x20\xfb\0\0"), None);
        assert_eq!(parse_request(b"KPF1\x20\xfb\x01\0"), None);
        assert_eq!(parse_request(b"GET / HT"), None);
    }

    #[test]
    fn port_forward_serves_the_host_only() {
        assert!(is_host(2));
        // The guest itself, and the loopback.
        assert!(!is_host(3));
        assert!(!is_host(1));
    }

    #[tokio::test]
    async fn port_forward_reaches_a_port_of_the_pod() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut pod, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 4];
            pod.read_exact(&mut buffer).await.unwrap();
            pod.write_all(&buffer).await.unwrap();
            pod.write_all(b" pong").await.unwrap();
        });

        let (mut host, agent) = duplex(1024);
        let served = tokio::spawn(serve(agent));
        host.write_all(&request(port)).await.unwrap();
        let mut answer = [0u8; 4];
        host.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, reply(CONNECTED));

        host.write_all(b"ping").await.unwrap();
        let mut echoed = Vec::new();
        // The pod closes once it has answered, and the host's side with it.
        host.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"ping pong");
        drop(host);
        served.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn port_forward_says_that_a_port_is_closed() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let (mut host, agent) = duplex(1024);
        let served = tokio::spawn(serve(agent));
        host.write_all(&request(port)).await.unwrap();
        let mut answer = Vec::new();
        host.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, reply(REFUSED));
        assert!(served.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn port_forward_refuses_what_is_no_request() {
        let (mut host, agent) = duplex(1024);
        let served = tokio::spawn(serve(agent));
        host.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        let mut answer = [0u8; 4];
        host.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, reply(BAD_REQUEST));
        assert!(served.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn port_forward_closes_an_idle_connection() {
        let (host, agent) = duplex(1024);
        let (pod, other) = duplex(1024);
        let idle = Duration::from_millis(50);
        let err = relay(agent, other, idle, idle, idle).await.unwrap_err();
        assert!(err.to_string().contains("nothing was carried"), "{}", err);
        drop((host, pod));
    }

    #[tokio::test]
    async fn port_forward_waits_little_for_a_silent_pod_after_the_host() {
        let (mut host, agent) = duplex(1024);
        let (pod, other) = duplex(1024);
        let long = Duration::from_secs(30);
        let short = Duration::from_millis(50);
        let relayed = tokio::spawn(relay(agent, other, long, short, long));
        host.shutdown().await.unwrap();
        let err = timeout(Duration::from_secs(10), relayed)
            .await
            .expect("the pod is waited for")
            .unwrap()
            .unwrap_err();
        assert!(err.to_string().contains("nothing was carried"), "{}", err);
        drop((host, pod));
    }

    #[tokio::test]
    async fn port_forward_carries_both_ways_at_once() {
        let (host, agent) = duplex(1024);
        let (pod, other) = duplex(1024);
        let long = Duration::from_secs(30);
        let relayed = tokio::spawn(relay(agent, other, long, long, long));
        // An echo: what it writes back waits for the host to read it, while
        // the host has more to write.
        let echo = tokio::spawn(async move {
            let (mut from, mut to) = tokio::io::split(pod);
            tokio::io::copy(&mut from, &mut to).await.unwrap();
            to.shutdown().await.unwrap();
        });
        let (mut from_agent, mut to_agent) = tokio::io::split(host);
        let sent = vec![7u8; 1 << 20];
        let size = sent.len();
        let writer = tokio::spawn(async move {
            to_agent.write_all(&sent).await.unwrap();
            to_agent.shutdown().await.unwrap();
        });

        let mut echoed = Vec::new();
        timeout(Duration::from_secs(20), from_agent.read_to_end(&mut echoed))
            .await
            .expect("the two ways wait for each other")
            .unwrap();
        assert_eq!(echoed.len(), size);
        assert!(echoed.iter().all(|byte| *byte == 7));
        writer.await.unwrap();
        echo.await.unwrap();
        relayed.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn port_forward_ends_when_both_sides_have_closed() {
        let (mut host, agent) = duplex(1024);
        let (mut pod, other) = duplex(1024);
        let long = Duration::from_secs(30);
        let relayed = tokio::spawn(relay(agent, other, long, long, long));

        host.write_all(b"last words").await.unwrap();
        host.shutdown().await.unwrap();
        let mut heard = Vec::new();
        pod.read_to_end(&mut heard).await.unwrap();
        assert_eq!(heard, b"last words");
        // The pod may still answer after the host has said all it has to say.
        pod.write_all(b"noted").await.unwrap();
        pod.shutdown().await.unwrap();
        let mut answer = Vec::new();
        host.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, b"noted");
        relayed.await.unwrap().unwrap();
    }
}
