// SPDX-License-Identifier: CC0-1.0

//! fork: a `forward` to an `instance` or `ip` target group, PERFORMED.
//!
//! An Application Load Balancer opens a connection to the target it chose and passes the
//! client's request on to it. This module does that for a target group whose protocol is
//! HTTP or HTTPS: it dials the target's address on the port the registration gives (an `ip`
//! target's own address, or the private IPv4 address EC2 holds for an `instance` target),
//! sends the request over HTTP/1.1, and answers the client with what the target answered.
//!
//! For an HTTPS target group the connection is TLS, and the target's certificate is not
//! checked: "the load balancer establishes TLS connections with the targets using
//! certificates that you install on the targets. The load balancer does not validate these
//! certificates" (Elastic Load Balancing User Guide, "Target groups for your Application Load
//! Balancers"). A self-signed certificate, an expired one and one naming another host are
//! all accepted; the handshake's own signature checks still apply.
//!
//! What the load balancer changes on the way, as an Application Load Balancer does
//! ("HTTP headers and Application Load Balancers", Elastic Load Balancing User Guide): the
//! hop-by-hop headers are dropped, and `X-Forwarded-Proto` and `X-Forwarded-Port` name the
//! listener's protocol and port. `X-Forwarded-For` is passed on as the client sent it and is
//! not extended: a request served in process carries no client connection address to append.
//!
//! What it answers when the target does not: [`TARGET_UNREACHABLE_STATUS`] (502) when the
//! address cannot be resolved, the connection is refused, or the answer is not HTTP, and
//! [`TARGET_TIMEOUT_STATUS`] (504) when the target sends nothing for the load balancer's
//! idle timeout. A TLS handshake the target fails is a 502.
//!
//! The idle timeout is the load balancer's `idle_timeout.timeout_seconds`, and it counts
//! INACTIVITY: "the period of time an existing client or target connection can remain
//! inactive, with no data being sent or received, before the load balancer closes the
//! connection" (Elastic Load Balancing User Guide, "Edit attributes for your Application
//! Load Balancer"). A target that keeps sending, a Server-Sent Events stream for one, is
//! relayed for as long as it lasts. On a request whose listener writes the answer as it
//! arrives (an [`emulator_server::ResponseBodySlot`] travels with it), the target's body is
//! relayed frame by frame; a target that goes idle after its head was relayed has its
//! connection closed, the 504 being no longer the load balancer's to send. A request made in
//! process gets the body whole, and one that goes idle before its end is a 504.

use std::future::Future as _;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use emulator_server::{ClientConnection, ProtocolSwitch, RelayError, RelayedBody, ResponseBodySlot};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Frame, SizeHint};
use hyper_util::rt::TokioIo;

use super::data_plane::{DataPlaneRequest, Served, TARGET_UNREACHABLE_STATUS};
use ::service_com_amazonaws_ec2_amazonec2::state as ec2;

/// What a load balancer answers when the target accepted the connection but did not answer
/// in time: "HTTP 504: Gateway Timeout".
pub const TARGET_TIMEOUT_STATUS: u16 = 504;

/// How long the connection to a target may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest answer body this emulator holds whole for a request made in process, a bound
/// of this module (an Application Load Balancer states none). A larger answer is a 502. A
/// body relayed as it arrives is not held, so it has no such bound.
pub const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024 * 1024;

/// The headers that describe one connection rather than the message, which a proxy does not
/// pass on (RFC 9110, section 7.6.1), plus the framing headers hyper writes itself.
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

/// Which target a `forward` chose, and how to reach it.
#[derive(Debug, Clone)]
pub(super) struct Proxied {
    pub(super) target: TargetAddress,
    /// The port the registration receives traffic on.
    pub(super) port: u16,
    /// The target group's protocol: HTTP, or HTTPS for a TLS connection to the target.
    pub(super) target_protocol: Option<String>,
    /// The listener the request reached, which `X-Forwarded-Proto` and `X-Forwarded-Port`
    /// name.
    pub(super) listener_protocol: Option<String>,
    pub(super) listener_port: Option<i32>,
    pub(super) target_group_arn: String,
    /// The security groups the scheduler running the target's workload declared; empty for
    /// a target whose groups are those of the interface holding its address.
    pub(super) guarding_group_ids: Vec<String>,
    /// The serving load balancer's security groups and own network interfaces: where the
    /// connection to the target comes from.
    pub(super) source_group_ids: Vec<String>,
    pub(super) source_interface_ids: Vec<String>,
    /// The serving load balancer's `idle_timeout.timeout_seconds`: how long the target may
    /// send nothing.
    pub(super) idle_timeout: Duration,
    /// The target-group stickiness cookie the answer hands back, for a client that does not
    /// hold it yet, as a `lambda` target's answer does.
    pub(super) set_cookie: Option<String>,
}

/// A registered target, as the target group's type names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TargetAddress {
    /// An `ip` target: the registration IS the address.
    Address(String),
    /// An `instance` target: the instance id, whose address EC2 holds.
    Instance(String),
}

/// Why a target was not reached.
#[derive(Debug)]
enum Failure {
    Unreachable(String),
    /// fork: the connection to the target did not open within [`CONNECT_TIMEOUT`]. AWS answers
    /// 504 for it as for an idle target, but the two have different causes: a target that
    /// accepts no connection is down or overloaded, an idle one is slow to answer.
    ConnectTimedOut,
    /// The target sent nothing for the load balancer's idle timeout.
    IdleTimedOut,
}

impl Failure {
    /// The status the load balancer answers with.
    fn status(&self) -> u16 {
        match self {
            Failure::Unreachable(_) => TARGET_UNREACHABLE_STATUS,
            Failure::ConnectTimedOut | Failure::IdleTimedOut => TARGET_TIMEOUT_STATUS,
        }
    }
}

/// Pass `request` on to the target `proxied` names, and answer with what it answered.
pub(super) async fn served<Eng: Send + Sync + 'static>(
    engine: &Eng,
    proxied: &Proxied,
    request: &DataPlaneRequest,
    body: &[u8],
    relayed: Option<&ResponseBodySlot>,
    switch: Option<&ProtocolSwitch>,
) -> Served {
    let Some(transport) = proxied.target_protocol.as_deref().and_then(Transport::of) else {
        tracing::warn!(
            target_group = %proxied.target_group_arn,
            protocol = ?proxied.target_protocol,
            "the target group's protocol is neither HTTP nor HTTPS, so the target was not reached"
        );
        return Served::status(TARGET_UNREACHABLE_STATUS);
    };
    let Some(address) = target_address(engine, &proxied.target) else {
        tracing::warn!(
            target_group = %proxied.target_group_arn,
            target = ?proxied.target,
            "EC2 holds no running instance with a private address for the target, so the \
             connection to it cannot be made"
        );
        return Served::status(TARGET_UNREACHABLE_STATUS);
    };
    // The traffic port is governed by the target's security groups as the health-check port
    // is: a connection no inbound rule admits does not arrive, so nothing answers it.
    if crate::state::traffic_admitted(
        engine,
        &proxied.guarding_group_ids,
        &proxied.source_group_ids,
        &proxied.source_interface_ids,
        &address,
        i32::from(proxied.port),
    ) == Some(false)
    {
        tracing::warn!(
            target_group = %proxied.target_group_arn,
            %address,
            port = proxied.port,
            "no inbound rule of the target's security groups admits the load balancer on the \
             traffic port, so the connection to it was not made"
        );
        return Served::status(TARGET_UNREACHABLE_STATUS);
    }
    match exchange(&address, transport, proxied, request, body, relayed, switch).await {
        Ok(mut served) => {
            if let Some(field) = proxied.set_cookie.clone() {
                served.headers.push(("set-cookie".to_string(), field));
            }
            served
        }
        Err(failure @ Failure::ConnectTimedOut) => {
            tracing::warn!(
                target_group = %proxied.target_group_arn,
                %address,
                port = proxied.port,
                connect_timeout = ?CONNECT_TIMEOUT,
                "the connection to the target did not open within the load balancer's connect timeout"
            );
            Served::status(failure.status())
        }
        Err(failure @ Failure::IdleTimedOut) => {
            tracing::warn!(
                target_group = %proxied.target_group_arn,
                %address,
                port = proxied.port,
                idle_timeout = ?proxied.idle_timeout,
                "the target sent nothing for the load balancer's idle timeout"
            );
            Served::status(failure.status())
        }
        Err(Failure::Unreachable(reason)) => {
            tracing::warn!(target_group = %proxied.target_group_arn, %address, port = proxied.port, %reason, "the target was not reached");
            Served::status(TARGET_UNREACHABLE_STATUS)
        }
    }
}

/// The address to dial for `target`: an `ip` target's own, or the private IPv4 address of
/// a RUNNING instance EC2 holds. `None` when EC2 holds no such instance.
fn target_address<Eng: Send + Sync + 'static>(engine: &Eng, target: &TargetAddress) -> Option<String> {
    match target {
        TargetAddress::Address(address) => Some(address.clone()),
        TargetAddress::Instance(instance_id) => {
            let inventory = ec2::service_state(engine)?;
            let store = inventory.lock();
            store
                .instances
                .get(instance_id)
                .filter(|instance| instance.state == ec2::InstanceStateName::Running)
                .map(|instance| instance.private_ip.clone())
                .filter(|address| !address.is_empty())
        }
    }
}

/// How the connection to a target is made: the target group's protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Transport {
    Http,
    Https,
}

impl Transport {
    /// The transport of a target group's `Protocol`, when it is one this module dials.
    pub(super) fn of(protocol: &str) -> Option<Self> {
        if protocol.eq_ignore_ascii_case("HTTP") {
            Some(Self::Http)
        } else if protocol.eq_ignore_ascii_case("HTTPS") {
            Some(Self::Https)
        } else {
            None
        }
    }
}

/// A connection to a target, plain or TLS.
trait TargetStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> TargetStream for T {}

/// Open the connection to the target, running the TLS handshake for an HTTPS group.
async fn connect(address: &str, port: u16, transport: Transport, connect_timeout: Duration) -> Result<Box<dyn TargetStream>, Failure> {
    let opened = tokio::time::timeout(connect_timeout, async {
        let tcp = tokio::net::TcpStream::connect((address, port))
            .await
            .map_err(|error| Failure::Unreachable(format!("connect: {error}")))?;
        match transport {
            Transport::Http => Ok::<Box<dyn TargetStream>, Failure>(Box::new(tcp)),
            Transport::Https => {
                let server_name = ::rustls::pki_types::ServerName::try_from(address.to_string())
                    .map_err(|error| Failure::Unreachable(format!("server name {address}: {error}")))?;
                let tls = target_tls_connector()
                    .connect(server_name, tcp)
                    .await
                    .map_err(|error| Failure::Unreachable(format!("TLS handshake: {error}")))?;
                Ok(Box::new(tls) as Box<dyn TargetStream>)
            }
        }
    })
    .await
    .map_err(|_| Failure::ConnectTimedOut)??;
    Ok(opened)
}

/// The TLS client a load balancer dials HTTPS targets with: any certificate is accepted
/// (see the module documentation), and the handshake's signatures are still verified.
fn target_tls_connector() -> tokio_rustls::TlsConnector {
    static CONNECTOR: std::sync::OnceLock<tokio_rustls::TlsConnector> = std::sync::OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            let provider = std::sync::Arc::new(::rustls::crypto::aws_lc_rs::default_provider());
            let config = ::rustls::ClientConfig::builder_with_provider(std::sync::Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .expect("the aws-lc-rs provider supports the default TLS versions")
                .dangerous()
                .with_custom_certificate_verifier(std::sync::Arc::new(UnverifiedTargetCertificate(provider)))
                .with_no_client_auth();
            tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
        })
        .clone()
}

/// Accepts any target certificate, as a load balancer does, while still checking that the
/// handshake was signed by the key the certificate carries.
#[derive(Debug)]
struct UnverifiedTargetCertificate(std::sync::Arc<::rustls::crypto::CryptoProvider>);

impl ::rustls::client::danger::ServerCertVerifier for UnverifiedTargetCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[::rustls::pki_types::CertificateDer<'_>],
        _server_name: &::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: ::rustls::pki_types::UnixTime,
    ) -> Result<::rustls::client::danger::ServerCertVerified, ::rustls::Error> {
        Ok(::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &::rustls::pki_types::CertificateDer<'_>,
        dss: &::rustls::DigitallySignedStruct,
    ) -> Result<::rustls::client::danger::HandshakeSignatureValid, ::rustls::Error> {
        ::rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &::rustls::pki_types::CertificateDer<'_>,
        dss: &::rustls::DigitallySignedStruct,
    ) -> Result<::rustls::client::danger::HandshakeSignatureValid, ::rustls::Error> {
        ::rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<::rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

async fn exchange(
    address: &str,
    transport: Transport,
    proxied: &Proxied,
    request: &DataPlaneRequest,
    body: &[u8],
    relayed: Option<&ResponseBodySlot>,
    switch: Option<&ProtocolSwitch>,
) -> Result<Served, Failure> {
    let stream = connect(address, proxied.port, transport, CONNECT_TIMEOUT).await?;
    // fork: a request that asks to change protocol is passed on asking for it too, when
    // there is a client connection to join to the target's ([`ProtocolSwitch`]).
    let upgrading = switch.and_then(|switch| requested_protocol(request).map(|protocol| (switch, protocol)));
    let outgoing = outgoing_request(proxied, request, body, upgrading.as_ref().map(|(_, protocol)| protocol.as_str()))?;
    let with_upgrades = upgrading.is_some();
    let idle = proxied.idle_timeout;
    // The head is the target's first data, so waiting for it is bounded by the idle timeout.
    let mut response = tokio::time::timeout(idle, async move {
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|error| Failure::Unreachable(format!("handshake: {error}")))?;
        // The connection is driven until the answer's body has been read or dropped, or,
        // for a switched protocol, until the connection has been handed over.
        tokio::spawn(async move {
            let ended = if with_upgrades {
                connection.with_upgrades().await
            } else {
                connection.await
            };
            if let Err(error) = ended {
                tracing::debug!(%error, "the connection to the target ended with an error");
            }
        });
        sender
            .send_request(outgoing)
            .await
            .map_err(|error| Failure::Unreachable(format!("request: {error}")))
    })
    .await
    .map_err(|_| Failure::IdleTimedOut)??;
    if response.status() == hyper::StatusCode::SWITCHING_PROTOCOLS {
        if let Some((switch, requested)) = upgrading {
            // The protocol the target switched to, which is the one asked for unless the
            // target named another.
            let protocol = response
                .headers()
                .get(hyper::header::UPGRADE)
                .and_then(|value| value.to_str().ok())
                .map_or(requested, str::to_string);
            let target_side = hyper::upgrade::on(&mut response);
            let Some(client_side) = switch.accept(&protocol) else {
                return Err(Failure::Unreachable(
                    "the client's connection was already handed over, so it cannot be joined to the target's".to_string(),
                ));
            };
            tokio::spawn(joined(client_side, target_side, proxied.target_group_arn.clone()));
            return Ok(Served {
                status: response.status().as_u16(),
                headers: relayed_headers(response.headers()),
                ..Served::default()
            });
        }
    }
    let (parts, incoming) = response.into_parts();
    let body = IdleTimeoutBody::new(incoming, idle, proxied.target_group_arn.clone());
    let served = Served {
        status: parts.status.as_u16(),
        headers: relayed_headers(&parts.headers),
        ..Served::default()
    };
    if let Some(slot) = relayed {
        slot.put(RelayedBody::new(body));
        return Ok(served);
    }
    let collected = Limited::new(body, MAX_RESPONSE_BODY_BYTES)
        .collect()
        .await
        .map_err(|error| {
            if error.downcast_ref::<TargetWentIdle>().is_some() {
                Failure::IdleTimedOut
            } else {
                Failure::Unreachable(format!("response body: {error}"))
            }
        })?
        .to_bytes();
    Ok(Served {
        body: collected.to_vec(),
        ..served
    })
}

/// fork: the protocol a request asks its connection to be switched to: the `Upgrade` header
/// of a request whose `Connection` header lists `upgrade` (RFC 9110, section 7.8).
fn requested_protocol(request: &DataPlaneRequest) -> Option<String> {
    let values = |wanted: &'static str| {
        request
            .headers
            .iter()
            .filter(move |(name, _)| name.eq_ignore_ascii_case(wanted))
            .map(|(_, value)| value.as_str())
    };
    let asked = values("connection")
        .flat_map(|value| value.split(','))
        .any(|option| option.trim().eq_ignore_ascii_case("upgrade"));
    if !asked {
        return None;
    }
    values("upgrade").next().map(str::to_string)
}

/// fork: relay bytes between the client's connection and the target's, both ways, until
/// either side closes. An Application Load Balancer also closes a switched connection that
/// stays idle for its idle timeout; this emulator leaves it open.
async fn joined(client_side: ClientConnection, target_side: hyper::upgrade::OnUpgrade, target_group_arn: String) {
    let mut client = match client_side.await {
        Ok(client) => client,
        Err(error) => {
            tracing::warn!(target_group = %target_group_arn, %error, "the client's connection did not switch protocol, so it was not joined to the target's");
            return;
        }
    };
    let mut target = match target_side.await {
        Ok(target) => TokioIo::new(target),
        Err(error) => {
            tracing::warn!(target_group = %target_group_arn, %error, "the target's connection did not switch protocol, so the client's was closed");
            return;
        }
    };
    if let Err(error) = tokio::io::copy_bidirectional(&mut client, &mut target).await {
        tracing::debug!(target_group = %target_group_arn, %error, "a switched connection ended with an error");
    }
}

/// fork: why a target's body ended early: it sent nothing for the idle timeout.
#[derive(Debug)]
struct TargetWentIdle(Duration);

impl std::fmt::Display for TargetWentIdle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the target sent nothing for the load balancer's idle timeout of {:?}", self.0)
    }
}

impl std::error::Error for TargetWentIdle {}

/// fork: a target's answer body that ends with [`TargetWentIdle`] when no frame arrives for
/// `idle`; each frame that does arrive starts the period again.
struct IdleTimeoutBody {
    inner: hyper::body::Incoming,
    idle: Duration,
    deadline: Pin<Box<tokio::time::Sleep>>,
    /// The target group the body comes from, for the log line a cut stream leaves.
    target_group_arn: String,
}

impl IdleTimeoutBody {
    fn new(inner: hyper::body::Incoming, idle: Duration, target_group_arn: String) -> Self {
        Self {
            inner,
            idle,
            deadline: Box::pin(tokio::time::sleep(idle)),
            target_group_arn,
        }
    }
}

impl Body for IdleTimeoutBody {
    type Data = Bytes;
    type Error = RelayError;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, RelayError>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(frame) => {
                let next = tokio::time::Instant::now() + this.idle;
                this.deadline.as_mut().reset(next);
                Poll::Ready(frame.map(|result| result.map_err(RelayError::from)))
            }
            Poll::Pending => match this.deadline.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    tracing::warn!(
                        target_group = %this.target_group_arn,
                        idle_timeout = ?this.idle,
                        "the target's answer went idle for the load balancer's idle timeout, \
                         so its connection is closed"
                    );
                    Poll::Ready(Some(Err(Box::new(TargetWentIdle(this.idle)))))
                }
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The request the target receives: the client's method, path, query, headers and body,
/// less the hop-by-hop headers, with the load balancer's forwarding headers.
fn outgoing_request(
    proxied: &Proxied,
    request: &DataPlaneRequest,
    body: &[u8],
    upgrade: Option<&str>,
) -> Result<hyper::Request<Full<Bytes>>, Failure> {
    let target = if request.query.is_empty() {
        request.path.clone()
    } else {
        format!("{}?{}", request.path, request.query)
    };
    let mut builder = hyper::Request::builder()
        .method(request.method.as_str())
        .uri(target);
    for (name, value) in forwarded_headers(proxied, request) {
        builder = builder.header(name, value);
    }
    // The two headers that ask the target to switch protocol describe a connection, so
    // they are written for this one rather than passed on.
    if let Some(protocol) = upgrade {
        builder = builder.header("connection", "upgrade").header("upgrade", protocol);
    }
    builder
        .body(Full::new(Bytes::copy_from_slice(body)))
        .map_err(|error| Failure::Unreachable(format!("the request cannot be sent on: {error}")))
}

/// The headers the target receives, in the order the client sent them, then the load
/// balancer's own.
pub(super) fn forwarded_headers(proxied: &Proxied, request: &DataPlaneRequest) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = request
        .headers
        .iter()
        .filter(|(name, _)| !is_dropped_request_header(name))
        .cloned()
        .collect();
    // The host the client addressed, which the target serves virtual hosts by.
    headers.push(("host".to_string(), request.host.clone()));
    if let Some(protocol) = &proxied.listener_protocol {
        headers.push(("x-forwarded-proto".to_string(), protocol.to_ascii_lowercase()));
    }
    if let Some(port) = proxied.listener_port {
        headers.push(("x-forwarded-port".to_string(), port.to_string()));
    }
    headers
}

/// Whether a request header is one the target does not receive as the client sent it.
fn is_dropped_request_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    HOP_BY_HOP_HEADERS.contains(&name.as_str())
        || name == "host"
        || name == "x-forwarded-proto"
        || name == "x-forwarded-port"
        || name == super::data_plane::FORWARDED_HOST_HEADER
}

/// The target's answer headers the client receives: all of them but the hop-by-hop ones.
fn relayed_headers(headers: &hyper::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| !HOP_BY_HOP_HEADERS.contains(&name.as_str()))
        .filter_map(|(name, value)| value.to_str().ok().map(|value| (name.as_str().to_string(), value.to_string())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxied() -> Proxied {
        Proxied {
            target: TargetAddress::Address("10.0.0.5".to_string()),
            port: 8080,
            target_protocol: Some("HTTP".to_string()),
            listener_protocol: Some("HTTP".to_string()),
            listener_port: Some(80),
            target_group_arn: "arn:aws:elasticloadbalancing:us-east-1:000000000000:targetgroup/t/1".to_string(),
            guarding_group_ids: Vec::new(),
            source_group_ids: Vec::new(),
            source_interface_ids: Vec::new(),
            idle_timeout: crate::state::DEFAULT_IDLE_TIMEOUT,
            set_cookie: None,
        }
    }

    fn request(headers: &[(&str, &str)]) -> DataPlaneRequest {
        DataPlaneRequest {
            method: "GET".to_string(),
            path: "/a".to_string(),
            query: String::new(),
            host: "internal-echo-1.us-east-1.elb.amazonaws.com".to_string(),
            headers: headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect(),
            port: None,
        }
    }

    #[test]
    fn the_target_gets_the_clients_headers_without_hop_by_hop_ones() {
        let headers = forwarded_headers(
            &proxied(),
            &request(&[("accept", "text/html"), ("connection", "keep-alive"), ("transfer-encoding", "chunked"), ("host", "127.0.0.1:9597")]),
        );
        assert!(headers.contains(&("accept".to_string(), "text/html".to_string())));
        assert!(!headers.iter().any(|(name, _)| name == "connection" || name == "transfer-encoding"));
        assert_eq!(headers.iter().filter(|(name, _)| name == "host").count(), 1);
    }

    #[test]
    fn http_and_https_are_the_protocols_dialled() {
        assert_eq!(Transport::of("HTTP"), Some(Transport::Http));
        assert_eq!(Transport::of("https"), Some(Transport::Https));
        assert_eq!(Transport::of("TCP"), None);
    }

    #[test]
    fn the_target_is_told_the_listeners_protocol_and_port() {
        let headers = forwarded_headers(&proxied(), &request(&[("x-forwarded-proto", "https")]));
        assert!(headers.contains(&("host".to_string(), "internal-echo-1.us-east-1.elb.amazonaws.com".to_string())));
        assert!(headers.contains(&("x-forwarded-proto".to_string(), "http".to_string())));
        assert!(headers.contains(&("x-forwarded-port".to_string(), "80".to_string())));
        assert_eq!(headers.iter().filter(|(name, _)| name == "x-forwarded-proto").count(), 1);
    }

    // fork: a target that takes the TCP connection but never completes the TLS handshake (an
    // overloaded Traefik on staging, 2026-12-21) is a connect timeout, not an idle target. The
    // log called it "sent nothing for the idle timeout" after 12 s, with an idle timeout of 60 s.
    #[tokio::test]
    async fn a_connection_that_does_not_open_in_time_is_a_connect_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let held = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(socket);
        });
        let opened = connect("127.0.0.1", port, Transport::Https, Duration::from_millis(200)).await;
        held.abort();
        match opened {
            Err(failure @ Failure::ConnectTimedOut) => assert_eq!(failure.status(), 504),
            Err(other) => panic!("a handshake that never completes is {other:?}, want ConnectTimedOut"),
            Ok(_) => panic!("the connection opened without a handshake"),
        }
    }

    // As on AWS: a connect timeout and an idle target are both a 504, a refused connection a 502.
    #[test]
    fn timeouts_answer_504_and_an_unreached_target_502() {
        assert_eq!(Failure::ConnectTimedOut.status(), 504);
        assert_eq!(Failure::IdleTimedOut.status(), 504);
        assert_eq!(Failure::Unreachable("refused".to_string()).status(), 502);
    }

    #[test]
    fn a_client_x_forwarded_for_is_passed_on_unchanged() {
        let headers = forwarded_headers(&proxied(), &request(&[("x-forwarded-for", "203.0.113.7")]));
        assert!(headers.contains(&("x-forwarded-for".to_string(), "203.0.113.7".to_string())));
    }
}
