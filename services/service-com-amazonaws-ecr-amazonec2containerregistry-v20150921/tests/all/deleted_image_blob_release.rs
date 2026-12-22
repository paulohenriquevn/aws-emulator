// SPDX-License-Identifier: CC0-1.0

//! What deleting an image gives back to the registry.
//!
//! RULE: `BatchDeleteImage` frees every blob of the deleted image that no image left in the
//! repository references, as Amazon ECR does, and those bytes stop counting against the
//! registry's byte budget (`EMULATOR_ECR_MAX_STORED_BYTES`). A blob another image still
//! references stays. Before, a delete freed only the manifest, so a long-running registry
//! that pushed and deleted images refused every push with 413 once the budget was spent
//! (#68).
//!
//! The budget is read once per process, so the case that fills it runs in a child copy of
//! this test binary started with a small budget.

use std::process::Command;

use serde_json::json;
use service_com_amazonaws_ecr_amazonec2containerregistry_v20150921 as ecr;
use smithy_server_runtime::MultiServiceRouter;

use crate::wire::{emulator, given_layer, ok, refused};

use ecr::state::{self, max_registry_caller_bytes, MAX_REGISTRY_CALLER_BYTES_ENV};

const KIB: usize = 1024;

/// The budget the child process runs with: one image of [`LAYER_BYTES`] fits, two do not.
const SMALL_BUDGET: usize = 64 * KIB;

/// The size of each layer the child pushes.
const LAYER_BYTES: usize = 40 * KIB;

/// The child test's path inside this binary, as libtest names it.
const FILLED_BUDGET_CHILD: &str =
    "deleted_image_blob_release::a_push_after_a_delete_fits_the_bytes_the_delete_freed";

/// A Docker image manifest naming `layers`, each as (digest, size).
fn manifest_of(layers: &[(&str, usize)]) -> String {
    let layers: Vec<_> = layers
        .iter()
        .map(|(digest, size)| {
            json!({
                "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                "digest": digest,
                "size": size,
            })
        })
        .collect();
    json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "layers": layers,
    })
    .to_string()
}

/// Store `manifest` in `repository` and answer its digest.
async fn put_image(router: &MultiServiceRouter, case: &str, repository: &str, manifest: &str) -> String {
    ok(
        router,
        case,
        "PutImage",
        &json!({"repositoryName": repository, "imageManifest": manifest}),
    )
    .await;
    state::manifest_digest(manifest)
}

/// Delete the image `digest` names from `repository`.
async fn delete_image(router: &MultiServiceRouter, case: &str, repository: &str, digest: &str) {
    let deleted = ok(
        router,
        case,
        "BatchDeleteImage",
        &json!({"repositoryName": repository, "imageIds": [{"imageDigest": digest}]}),
    )
    .await;
    assert_eq!(
        deleted["failures"].as_array().map(Vec::len),
        Some(0),
        "case {case:?}: the delete must succeed, got {deleted}"
    );
}

/// Starts this test binary again with a budget one image fills and runs
/// [`a_push_after_a_delete_fits_the_bytes_the_delete_freed`] in it.
#[test]
fn deleting_an_image_returns_its_bytes_to_the_registry_budget() {
    let binary = std::env::current_exe().expect("the test binary's own path");
    let output = Command::new(binary)
        .args([FILLED_BUDGET_CHILD, "--exact", "--ignored", "--nocapture"])
        .env(MAX_REGISTRY_CALLER_BYTES_ENV, SMALL_BUDGET.to_string())
        .output()
        .expect("the child test binary must start");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "the child run with a {SMALL_BUDGET} byte budget must pass exactly one test, got {}\n\
         stdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
}

/// Run only by [`deleting_an_image_returns_its_bytes_to_the_registry_budget`], in a process
/// whose budget holds one image of [`LAYER_BYTES`] and not two.
#[tokio::test]
#[ignore = "runs in a child process that deleting_an_image_returns_its_bytes_to_the_registry_budget starts with a small budget"]
async fn a_push_after_a_delete_fits_the_bytes_the_delete_freed() {
    if std::env::var_os(MAX_REGISTRY_CALLER_BYTES_ENV).is_none() {
        eprintln!("skipped: {MAX_REGISTRY_CALLER_BYTES_ENV} is unset, so the budget was not lowered");
        return;
    }
    assert_eq!(max_registry_caller_bytes(), SMALL_BUDGET);
    let case = "push, delete, push again";
    let router = emulator();
    ok(&router, case, "CreateRepository", &json!({"repositoryName": "reclaim"})).await;

    let first = vec![1u8; LAYER_BYTES];
    let layer = given_layer(&router, case, "reclaim", &first).await;
    let image = put_image(&router, case, "reclaim", &manifest_of(&[(&layer, LAYER_BYTES)])).await;
    delete_image(&router, case, "reclaim", &image).await;

    // The second layer fits only if the first one's bytes left the budget.
    let second = vec![2u8; LAYER_BYTES];
    let layer = given_layer(&router, case, "reclaim", &second).await;
    put_image(&router, case, "reclaim", &manifest_of(&[(&layer, LAYER_BYTES)])).await;
}

/// A blob the deleted image shares with an image that stays is still in the repository: a
/// new manifest can name it without uploading it again. A blob only the deleted image
/// used is not.
#[tokio::test]
async fn a_blob_another_image_still_references_survives_the_delete() {
    let case = "shared layer";
    let router = emulator();
    ok(&router, case, "CreateRepository", &json!({"repositoryName": "shared"})).await;
    let shared = given_layer(&router, case, "shared", b"shared-layer").await;
    let own = given_layer(&router, case, "shared", b"own-layer").await;
    let shared_size = b"shared-layer".len();
    let own_size = b"own-layer".len();

    let leaving = put_image(
        &router,
        case,
        "shared",
        &manifest_of(&[(&shared, shared_size), (&own, own_size)]),
    )
    .await;
    put_image(&router, case, "shared", &manifest_of(&[(&shared, shared_size)])).await;
    delete_image(&router, case, "shared", &leaving).await;

    // A new image names the shared layer beside a fresh one, without uploading it again.
    let fresh = given_layer(&router, case, "shared", b"fresh-layer").await;
    put_image(
        &router,
        case,
        "shared",
        &manifest_of(&[(&shared, shared_size), (&fresh, b"fresh-layer".len())]),
    )
    .await;

    // The layer only the deleted image used is gone: a manifest naming it is refused.
    refused(
        &router,
        case,
        "PutImage",
        &json!({"repositoryName": "shared", "imageManifest": manifest_of(&[(&own, own_size)])}),
        "LayersNotFoundException",
    )
    .await;
}
