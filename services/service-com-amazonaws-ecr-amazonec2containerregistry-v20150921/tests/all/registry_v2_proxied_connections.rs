// SPDX-License-Identifier: CC0-1.0

//! A registry transfer and the connections the emulator proxies share one async runtime:
//! the ElastiCache and RDS endpoints relay their clients' bytes on the threads that answer
//! `docker pull` and `docker push`.
//!
//! The RULE asserted: **a connection relayed on that runtime keeps answering while the
//! registry endpoint sends or receives a large layer.** The relay here is the one those
//! endpoints run (`copy_bidirectional`), the runtime has a single worker thread so a transfer
//! that holds the thread always shows, and the client and its server live on threads of their
//! own, so only the relay can be late.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde_json::json;
use service_com_amazonaws_ecr_amazonec2containerregistry_v20150921::state::{
    service_state, LayerBlob, LayerFilesystem,
};
use smithy_server_runtime::MultiServiceRouter;

use crate::wire::{at, emulator_with_engine, layer_digest, ok, REGION, REGISTRY_ID};

const REPOSITORY: &str = "team/large-layer";

/// Copying this much takes several times [`LONGEST_STALL`] on any machine.
const PULLED_LAYER_BYTES: usize = 256 * 1024 * 1024;

/// Hashing this much takes several times [`LONGEST_STALL`] on any machine.
const PUSHED_LAYER_BYTES: usize = 64 * 1024 * 1024;

/// What a relayed round trip may take during a transfer. One takes well under a
/// millisecond on an idle machine.
const LONGEST_STALL: Duration = Duration::from_millis(20);

/// Each case keeps the best of this many transfers: a transfer that holds the thread stalls
/// the relay every time, and a busy machine does not.
const TRANSFERS: usize = 5;

/// A client that sends one byte through the relay, waits for it to come back and starts
/// again, recording when each round trip started and ended.
struct RelayedClient {
    round_trips: Arc<Mutex<Vec<(Instant, Instant)>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RelayedClient {
    /// Start an echo server, a relay to it on `runtime`, and a client of the relay.
    fn start(runtime: &tokio::runtime::Runtime) -> Self {
        let echo = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the echo server");
        let echo_address = echo.local_addr().expect("the echo address");
        std::thread::spawn(move || {
            let (mut conn, _) = echo.accept().expect("the relay connects");
            conn.set_nodelay(true).expect("nodelay");
            let mut byte = [0u8; 1];
            while conn.read_exact(&mut byte).is_ok() && conn.write_all(&byte).is_ok() {}
        });

        let relay = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .expect("bind the relay");
        let relay_address = relay.local_addr().expect("the relay address");
        runtime.spawn(async move {
            let (mut client, _) = relay.accept().await.expect("the client connects");
            let mut upstream = tokio::net::TcpStream::connect(echo_address)
                .await
                .expect("the echo server answers");
            client.set_nodelay(true).expect("nodelay");
            upstream.set_nodelay(true).expect("nodelay");
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        let round_trips = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (recorded, stopped) = (Arc::clone(&round_trips), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            let mut conn = std::net::TcpStream::connect(relay_address).expect("reach the relay");
            conn.set_nodelay(true).expect("nodelay");
            let mut byte = [7u8; 1];
            while !stopped.load(Ordering::Relaxed) {
                let started = Instant::now();
                conn.write_all(&byte).expect("send through the relay");
                conn.read_exact(&mut byte).expect("the relay answers");
                recorded.lock().expect("the record").push((started, Instant::now()));
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        Self {
            round_trips,
            stop,
            thread: Some(thread),
        }
    }

    /// The longest round trip that overlaps `from..to`.
    fn longest_between(&self, from: Instant, to: Instant) -> Duration {
        // The round trip a stall held up ends just after the transfer does.
        std::thread::sleep(Duration::from_millis(50));
        let round_trips = self.round_trips.lock().expect("the record");
        assert!(!round_trips.is_empty(), "the relay never answered");
        round_trips
            .iter()
            .filter(|(started, ended)| *started <= to && *ended >= from)
            .map(|(started, ended)| *ended - *started)
            .max()
            .unwrap_or_default()
    }
}

impl Drop for RelayedClient {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A runtime with the one worker thread every task shares.
fn one_worker_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a tokio runtime")
}

/// The `docker login` credential for a router that holds [`REPOSITORY`].
async fn given_repository(router: &MultiServiceRouter) -> String {
    ok(router, "repository", "CreateRepository", &json!({"repositoryName": REPOSITORY})).await;
    let issued = ok(router, "credential", "GetAuthorizationToken", &json!({})).await;
    let token = at(&issued, "/authorizationData/0/authorizationToken")
        .as_str()
        .expect("a token")
        .to_string();
    format!("Basic {token}")
}

/// One registry request, served on the runtime's worker as the emulator serves it. Answers
/// its status, its body's length, and when it started and ended.
async fn transfer(
    router: &Arc<MultiServiceRouter>,
    credential: &str,
    method: &str,
    path: &str,
    body: &Bytes,
) -> (u16, usize, Instant, Instant) {
    let request = ::http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", format!("{REGISTRY_ID}.dkr.ecr.{REGION}.amazonaws.com"))
        .header("authorization", credential)
        .body(body.clone())
        .expect("a well-formed request");
    let router = Arc::clone(router);
    tokio::spawn(async move {
        let started = Instant::now();
        let answered = router.dispatch(request).await;
        let (status, length) = (answered.status().as_u16(), answered.body().len());
        drop(answered);
        (status, length, started, Instant::now())
    })
    .await
    .expect("the registry answers")
}

/// The shortest of the stalls [`TRANSFERS`] identical requests caused on a relayed connection.
fn stall_during(
    runtime: &tokio::runtime::Runtime,
    router: &Arc<MultiServiceRouter>,
    (credential, method, path): (&str, &str, &str),
    body: &Bytes,
    expected: (u16, usize),
) -> Duration {
    let client = RelayedClient::start(runtime);
    (0..TRANSFERS)
        .map(|_| {
            std::thread::sleep(Duration::from_millis(50));
            let (status, length, from, to) =
                runtime.block_on(transfer(router, credential, method, path, body));
            assert_eq!((status, length), expected, "{method} {path}");
            client.longest_between(from, to)
        })
        .min()
        .expect("at least one transfer")
}

#[test]
fn a_layer_download_does_not_stall_a_proxied_connection() {
    let runtime = one_worker_runtime();
    let (router, engine) = emulator_with_engine();
    let router = Arc::new(router);
    let credential = runtime.block_on(given_repository(&router));
    // Held directly: pushing it would hash it several times before the case starts.
    let digest = format!("sha256:{}", "ab".repeat(32));
    service_state(&*engine)
        .expect("the ecr store is reachable")
        .lock()
        .repository_mut(REPOSITORY)
        .expect("the repository exists")
        .layer_blobs
        .insert(
            digest.clone(),
            LayerBlob {
                digest: digest.clone(),
                size: None,
                media_type: None,
                filesystem: LayerFilesystem::default(),
                content: Some(
                    service_com_amazonaws_ecr_amazonec2containerregistry_v20150921::state::blob_store::store_bytes(
                        &vec![1u8; PULLED_LAYER_BYTES],
                    )
                    .expect("the layer is written to the blob store"),
                ),
            },
        );

    let stall = stall_during(
        &runtime,
        &router,
        (&credential, "GET", &format!("/v2/{REPOSITORY}/blobs/{digest}")),
        &Bytes::new(),
        (200, PULLED_LAYER_BYTES),
    );

    assert!(
        stall < LONGEST_STALL,
        "a proxied connection waited {stall:?} for a layer download"
    );
}

#[test]
fn a_layer_upload_does_not_stall_a_proxied_connection() {
    let runtime = one_worker_runtime();
    let (router, _engine) = emulator_with_engine();
    let router = Arc::new(router);
    let credential = runtime.block_on(given_repository(&router));
    let layer = Bytes::from(vec![1u8; PUSHED_LAYER_BYTES]);
    let digest = layer_digest(&layer).replace(':', "%3A");

    let stall = stall_during(
        &runtime,
        &router,
        (&credential, "POST", &format!("/v2/{REPOSITORY}/blobs/uploads/?digest={digest}")),
        &layer,
        (201, 0),
    );

    assert!(
        stall < LONGEST_STALL,
        "a proxied connection waited {stall:?} for a layer upload"
    );
}
