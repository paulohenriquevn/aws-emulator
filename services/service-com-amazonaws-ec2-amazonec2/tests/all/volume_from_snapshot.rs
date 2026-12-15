// SPDX-License-Identifier: CC0-1.0

//! fork: `CreateVolume` from a snapshot, driven over `ec2Query`.

use smithy_server_runtime::MultiServiceRouter;

use super::ec2_query::{call, element, error_code};
use super::volume_lifecycle::{p, past_the_transition, zone_name, REGION};

const KEY: &str = "arn:aws:kms:us-east-1:000000000000:key/11111111-2222-3333-4444-555555555555";

async fn accepted(
    router: &MultiServiceRouter,
    action: &str,
    params: &[(String, String)],
) -> String {
    let (status, body) = call(router, REGION, action, params).await;
    assert_eq!(status, 200, "{action} {params:?} was refused: {body}");
    body
}

/// A volume of 4 GiB created with `extra`, and the id of a snapshot of it that has just
/// started.
async fn snapshot_of_a_volume(router: &MultiServiceRouter, extra: &[(String, String)]) -> String {
    let mut params = vec![p("AvailabilityZone", zone_name(0)), p("Size", "4")];
    params.extend_from_slice(extra);
    let volume = accepted(router, "CreateVolume", &params).await;
    let volume_id = element(&volume, "volumeId").expect("a volume id");
    let snapshot = accepted(router, "CreateSnapshot", &[p("VolumeId", volume_id)]).await;
    element(&snapshot, "snapshotId").expect("a snapshot id")
}

fn restore(snapshot_id: &str, extra: &[(String, String)]) -> Vec<(String, String)> {
    let mut params = vec![
        p("AvailabilityZone", zone_name(0)),
        p("SnapshotId", snapshot_id),
    ];
    params.extend_from_slice(extra);
    params
}

#[tokio::test]
async fn a_volume_is_restored_at_the_size_of_its_snapshot_or_larger() {
    let router = super::ec2_query::emulator().0;
    let snapshot_id = snapshot_of_a_volume(&router, &[]).await;
    past_the_transition().await;

    for (requested, expected) in [(None, "4"), (Some("4"), "4"), (Some("9"), "9")] {
        let extra: Vec<_> = requested.iter().map(|size| p("Size", *size)).collect();
        let created = accepted(&router, "CreateVolume", &restore(&snapshot_id, &extra)).await;
        let volume_id = element(&created, "volumeId").expect("a volume id");
        let described = accepted(&router, "DescribeVolumes", &[p("VolumeId.1", volume_id)]).await;
        for body in [&created, &described] {
            assert_eq!(element(body, "size").as_deref(), Some(expected), "{body}");
            assert_eq!(
                element(body, "snapshotId").as_deref(),
                Some(snapshot_id.as_str()),
                "{body}"
            );
            assert_eq!(element(body, "encrypted").as_deref(), Some("false"), "{body}");
        }
    }

    let (status, body) = call(
        &router,
        REGION,
        "CreateVolume",
        &restore(&snapshot_id, &[p("Size", "3")]),
    )
    .await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (400, "InvalidParameterValue"),
        "{body}"
    );
}

#[tokio::test]
async fn a_volume_of_an_encrypted_snapshot_is_encrypted_under_its_key() {
    let router = super::ec2_query::emulator().0;
    let snapshot_id =
        snapshot_of_a_volume(&router, &[p("Encrypted", "true"), p("KmsKeyId", KEY)]).await;
    past_the_transition().await;

    let restored = accepted(&router, "CreateVolume", &restore(&snapshot_id, &[])).await;
    assert_eq!(element(&restored, "encrypted").as_deref(), Some("true"), "{restored}");
    assert_eq!(element(&restored, "kmsKeyId").as_deref(), Some(KEY), "{restored}");
}

#[tokio::test]
async fn a_snapshot_that_has_not_completed_is_refused() {
    let router = super::ec2_query::emulator().0;
    let snapshot_id = snapshot_of_a_volume(&router, &[]).await;

    let (status, body) =
        call(&router, REGION, "CreateVolume", &restore(&snapshot_id, &[])).await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (400, "IncorrectState"),
        "{body}"
    );
}

#[tokio::test]
async fn a_deleted_snapshot_is_not_found() {
    let router = super::ec2_query::emulator().0;
    let snapshot_id = snapshot_of_a_volume(&router, &[]).await;
    past_the_transition().await;
    accepted(&router, "DeleteSnapshot", &[p("SnapshotId", &snapshot_id)]).await;

    let (status, body) =
        call(&router, REGION, "CreateVolume", &restore(&snapshot_id, &[])).await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (400, "InvalidSnapshot.NotFound"),
        "{body}"
    );
}

#[tokio::test]
async fn a_client_token_names_one_restore() {
    let router = super::ec2_query::emulator().0;
    let first = snapshot_of_a_volume(&router, &[]).await;
    let second = snapshot_of_a_volume(&router, &[]).await;
    past_the_transition().await;

    let token = [p("ClientToken", "restore-1")];
    let created = accepted(&router, "CreateVolume", &restore(&first, &token)).await;
    let replayed = accepted(&router, "CreateVolume", &restore(&first, &token)).await;
    assert_eq!(element(&created, "volumeId"), element(&replayed, "volumeId"));

    let (status, body) = call(&router, REGION, "CreateVolume", &restore(&second, &token)).await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (400, "IdempotentParameterMismatch"),
        "{body}"
    );
}
