// SPDX-License-Identifier: CC0-1.0

//! A CloudFront distribution serves the viewer the headers its origin answered with, whatever
//! the status, end to end through the data port the binary serves, as LoopScale's staging
//! runs a tenant app: the distribution's origin is an Application Load Balancer this emulator
//! serves, forwarding to an `ip` target that is a real HTTP server on a loopback port.
//!
//! CloudFront passes an origin's response headers on to the viewer; it removes or replaces
//! only the ones it documents ("HTTP response headers that CloudFront removes or replaces",
//! CloudFront Developer Guide): the hop-by-hop headers, and its own `X-Cache` and
//! `X-Amz-Cf-Id`, which describe the edge's handling of the request and not the origin's. A
//! paused app answers 503 with `Retry-After` and `X-Loopscale-State`, and a client that waits
//! and retries reads them, so the edge must not drop them; the load balancer in front of the
//! app already passes them on, and the first case proves it.
//!
//! An answer the edge caches keeps its headers too: a viewer served from the cache gets the
//! headers the origin answered the request that filled the entry with.

mod support;

use std::time::Duration;

use support::{cell_load_balancer, element, on_authenticating_router, on_data_port, send, signed_by_emulator, Router, CLOUDFRONT};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// `Managed-CachingDisabled`, which caches nothing and enables no compression.
const CACHING_DISABLED: &str = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad";

/// `Managed-CachingOptimized`, which caches a 200 for a day.
const CACHING_OPTIMIZED: &str = "658327ea-f89d-4fab-a63d-7e88639e58f6";

/// The body of the paused app's answer.
const PAUSED_BODY: &str = "This app is paused. Its owner can resume it from LoopScale.\n";

/// The body of the cacheable answer.
const CACHED_BODY: &str = "version 7\n";

/// An HTTP target on a loopback port that answers `GET /paused` as a paused app does (503 with
/// `Retry-After`, `X-Loopscale-State` and `Cache-Control`), `GET /cached` with a 200 carrying
/// headers of the app's own, and any other path, the health check's included, with an empty
/// 200. Both answers also carry an `X-Cache` of their own, which the edge replaces with its
/// own. Answers its port.
async fn app_target() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a loopback port");
    let port = listener.local_addr().expect("a bound address").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buffer = [0u8; 4096];
                while !received.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => received.extend_from_slice(&buffer[..read]),
                    }
                }
                let answer = if received.starts_with(b"GET /paused ") {
                    format!(
                        "HTTP/1.1 503 Service Unavailable\r\ncontent-type: text/plain; charset=utf-8\r\n\
                         retry-after: 60\r\nx-loopscale-state: paused\r\ncache-control: no-store\r\n\
                         x-cache: from the origin\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{PAUSED_BODY}",
                        PAUSED_BODY.len()
                    )
                } else if received.starts_with(b"GET /cached ") {
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\nx-app-version: 7\r\n\
                         etag: \"v7\"\r\nx-cache: from the origin\r\ncontent-length: {}\r\n\
                         connection: close\r\n\r\n{CACHED_BODY}",
                        CACHED_BODY.len()
                    )
                } else {
                    "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()
                };
                let _ = stream.write_all(answer.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    port
}

/// A deployed distribution whose one origin is `origin` (a load balancer's DNS name, over
/// HTTP), and whose default behaviour carries `cache_policy_id`; answers its id.
async fn distribution(router: &Router, origin: &str, cache_policy_id: &str) -> String {
    let body = format!(
        "<DistributionConfig xmlns=\"http://cloudfront.amazonaws.com/doc/2020-05-31/\">\
         <CallerReference>tenant-app-headers</CallerReference>\
         <Origins><Quantity>1</Quantity><Items><Origin>\
         <Id>cell</Id><DomainName>{origin}</DomainName>\
         <CustomOriginConfig><HTTPPort>80</HTTPPort><HTTPSPort>443</HTTPSPort>\
         <OriginProtocolPolicy>http-only</OriginProtocolPolicy>\
         <OriginReadTimeout>10</OriginReadTimeout></CustomOriginConfig>\
         </Origin></Items></Origins>\
         <DefaultCacheBehavior><TargetOriginId>cell</TargetOriginId>\
         <ViewerProtocolPolicy>allow-all</ViewerProtocolPolicy>\
         <CachePolicyId>{cache_policy_id}</CachePolicyId>\
         </DefaultCacheBehavior>\
         <Comment>tenant app</Comment><PriceClass>PriceClass_All</PriceClass><Enabled>true</Enabled>\
         </DistributionConfig>"
    );
    let headers = [("content-type", "application/xml")];
    let created = send(
        router,
        signed_by_emulator(&CLOUDFRONT, "POST", "/2020-05-31/distribution", &headers, &body),
    )
    .await;
    assert_eq!(created.status, 201, "CreateDistribution: {}", created.text);
    let id = element(&created.text, "Id");
    let path = format!("/2020-05-31/distribution/{id}");
    for _ in 0..100 {
        let read = send(router, signed_by_emulator(&CLOUDFRONT, "GET", &path, &[], "")).await;
        if element(&read.text, "Status") == "Deployed" {
            return id;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("the distribution {id} did not deploy");
}

/// Who the viewer's request is addressed to.
#[derive(Clone, Copy)]
enum Addressed {
    /// The load balancer, by its DNS name as the `Host`, as the edge's origin request is.
    LoadBalancer,
    /// A distribution under `cache_policy_id`, on its data-plane path, as a reverse proxy in
    /// front of the emulator forwards a viewer request.
    Distribution { cache_policy_id: &'static str },
}

/// Run `case` with the [`app_target`] behind a load balancer, addressed as `addressed` says,
/// and the router served on a data port. `case` is handed a function that builds the viewer
/// request for a path.
fn on_served_app(
    addressed: Addressed,
    case: impl FnOnce(Box<dyn Fn(&str) -> reqwest::RequestBuilder + Send>) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>
        + Send
        + 'static,
) {
    on_authenticating_router(move |router, engine| {
        Box::pin(async move {
            let port = app_target().await;
            let (_, cell) = cell_load_balancer(&router, &engine, port).await;
            let distribution_id = match addressed {
                Addressed::LoadBalancer => None,
                Addressed::Distribution { cache_policy_id } => Some(distribution(&router, &cell, cache_policy_id).await),
            };
            let (client, endpoint) = on_data_port(router).await;
            let request = move |path: &str| match &distribution_id {
                None => client.get(format!("https://{endpoint}{path}")).header("host", cell.clone()),
                Some(id) => client
                    .get(format!("https://{endpoint}/_aws/cloudfront/{id}{path}"))
                    .header("host", "x.apps.example.com"),
            };
            case(Box::new(request)).await;
        })
    });
}

/// The value of header `name` in `answer`, or an empty string when it carries none.
fn header(answer: &reqwest::Response, name: &str) -> String {
    answer
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

/// Ask for the paused app's path and check that the viewer got the app's 503 whole: its
/// status, its `Retry-After`, `X-Loopscale-State` and `Cache-Control`, and its body.
async fn paused_answer_reaches_the_viewer(request: reqwest::RequestBuilder) -> reqwest::header::HeaderMap {
    let answer = tokio::time::timeout(Duration::from_secs(20), request.send())
        .await
        .expect("an answer in time")
        .expect("an answer");
    assert_eq!(answer.status(), 503);
    assert_eq!(header(&answer, "retry-after"), "60", "headers: {:?}", answer.headers());
    assert_eq!(header(&answer, "x-loopscale-state"), "paused", "headers: {:?}", answer.headers());
    assert_eq!(header(&answer, "cache-control"), "no-store", "headers: {:?}", answer.headers());
    assert_eq!(header(&answer, "content-type"), "text/plain; charset=utf-8");
    let headers = answer.headers().clone();
    assert_eq!(answer.text().await.expect("a whole body"), PAUSED_BODY);
    headers
}

#[test]
fn a_load_balancer_passes_its_targets_5xx_headers_on() {
    on_served_app(Addressed::LoadBalancer, |request| {
        Box::pin(async move {
            paused_answer_reaches_the_viewer(request("/paused")).await;
        })
    });
}

#[test]
fn a_distribution_passes_its_origins_5xx_headers_on() {
    on_served_app(
        Addressed::Distribution {
            cache_policy_id: CACHING_DISABLED,
        },
        |request| {
            Box::pin(async move {
                let headers = paused_answer_reaches_the_viewer(request("/paused")).await;
                // The edge's own description of the request replaces the origin's.
                assert_eq!(
                    headers.get("x-cache").and_then(|value| value.to_str().ok()),
                    Some("Error from cloudfront"),
                    "headers: {headers:?}"
                );
                assert_eq!(headers.get_all("x-cache").iter().count(), 1, "headers: {headers:?}");
            })
        },
    );
}

#[test]
fn a_distribution_that_caches_serves_the_origins_headers_from_the_cache_too() {
    on_served_app(
        Addressed::Distribution {
            cache_policy_id: CACHING_OPTIMIZED,
        },
        |request| {
            Box::pin(async move {
                for expected_x_cache in ["Miss from cloudfront", "Hit from cloudfront"] {
                    let answer = tokio::time::timeout(Duration::from_secs(20), request("/cached").send())
                        .await
                        .expect("an answer in time")
                        .expect("an answer");
                    assert_eq!(answer.status(), 200);
                    assert_eq!(header(&answer, "x-cache"), expected_x_cache, "headers: {:?}", answer.headers());
                    assert_eq!(answer.headers().get_all("x-cache").iter().count(), 1);
                    assert_eq!(header(&answer, "x-app-version"), "7", "{expected_x_cache}: {:?}", answer.headers());
                    assert_eq!(header(&answer, "etag"), "\"v7\"", "{expected_x_cache}: {:?}", answer.headers());
                    assert_eq!(answer.text().await.expect("a whole body"), CACHED_BODY);
                }
            })
        },
    );
}
