// SPDX-License-Identifier: CC0-1.0

//! When a service-linked role EXISTS, read end to end over the awsQuery wire.
//!
//! A service-linked role exists only once it was created: through
//! `CreateServiceLinkedRole`, or by the service creating it the first time the account
//! uses it. Until then the name AWS publishes for the service names no role, and
//! `GetRole` answers `NoSuchEntity` (HTTP 404) for it, as it does for any name the
//! account holds no role under. Once created, the role is reported under that
//! published name, filed under `/aws-service-role/<principal>/` and trusted by that
//! principal; once its deletion is submitted and completes, it is gone again.
//!
//! Each suite is a TABLE whose rows differ along what the rule generalises over: the
//! service principal and its label count, the shape of the published name (named for
//! the service, for a feature of it, or carrying a resource-type suffix), the case
//! the request spells the name in, and whether any service publishes the name at
//! all. The awsQuery harness (router, call, element) is the one
//! `tests/all/user_lifecycle.rs` owns, so every suite in this crate builds and reads
//! a request the same way.

use service_com_amazonaws_iam_awsidentitymanagementv20100508::state::{
    self, PUBLISHED_SERVICE_LINKED_ROLE_NAMES,
};

use crate::service_linked_role_deletion::deletion_span;
use crate::user_lifecycle::{account_id, call, element, elements, error_code, router};

/// Catalog rows written out by hand (the service principal and the role name AWS
/// publishes for it), so this suite pins the catalog's CONTENT independently of the
/// table the service reads.
///
/// Source: the "Using service-linked roles for <service>" page of each service's own
/// user guide, the same documentation
/// `src/state.rs`'s `PUBLISHED_SERVICE_LINKED_ROLE_NAMES` cites. Rows span a name
/// that is a feature of a service rather than the service itself (AWS Backup Audit
/// Manager's report runner, under the three-label principal
/// `reports.backup.amazonaws.com`), the plain service's own role, a name nothing like
/// the principal's first label, and one carrying the resource type it scales.
const PUBLISHED_ROWS: &[(&str, &str)] = &[
    ("reports.backup.amazonaws.com", "AWSServiceRoleForBackupReports"),
    ("backup.amazonaws.com", "AWSServiceRoleForBackup"),
    ("ops.apigateway.amazonaws.com", "AWSServiceRoleForAPIGateway"),
    (
        "ecs.application-autoscaling.amazonaws.com",
        "AWSServiceRoleForApplicationAutoScaling_ECSService",
    ),
    // A name whose capitalisation the principal does not carry: the principal is
    // `codestar-notifications`, the published role is AWSServiceRoleForCodeStarNotifications
    // ("Using service-linked roles for AWS CodeStar Notifications").
    (
        "codestar-notifications.amazonaws.com",
        "AWSServiceRoleForCodeStarNotifications",
    ),
];

/// Assert `GetRole` on `role_name` answers 404 `NoSuchEntity`.
async fn assert_role_not_found(
    router: &smithy_server_runtime::MultiServiceRouter,
    case: &str,
    role_name: &str,
) {
    let (status, body) = call(router, "GetRole", &[("RoleName", role_name)]).await;
    assert_eq!(status, 404, "case {case:?}: expected 404, got {status}: {body}");
    assert_eq!(
        error_code(&body),
        "NoSuchEntity",
        "case {case:?}: expected NoSuchEntity, got {:?}",
        error_code(&body)
    );
}

/// Create the service-linked role of `service_principal`, answering the create's
/// response body.
async fn create_service_linked_role(
    router: &smithy_server_runtime::MultiServiceRouter,
    case: &str,
    service_principal: &str,
) -> String {
    let (status, body) = call(
        router,
        "CreateServiceLinkedRole",
        &[("AWSServiceName", service_principal)],
    )
    .await;
    assert_eq!(
        status, 200,
        "case {case:?}: expected the create to succeed, got {status}: {body}"
    );
    body
}

/// RULE: a service-linked role exists only once it was created, so for EVERY name
/// AWS publishes for a service, `GetRole` before any create answers 404
/// `NoSuchEntity`, and the read stores nothing: the account still lists no role.
#[tokio::test]
async fn a_published_name_nobody_created_is_not_found() {
    let router = router();

    // Rows: every catalog entry, so the rule is asserted over the whole class of
    // published names rather than over the one a fixture happens to read.
    for (_, published_name) in PUBLISHED_SERVICE_LINKED_ROLE_NAMES {
        assert_role_not_found(&router, published_name, published_name).await;
    }

    let (status, body) = call(&router, "ListRoles", &[]).await;
    assert_eq!(status, 200, "expected ListRoles 200, got {status}: {body}");
    assert_eq!(
        elements(&body, "RoleName"),
        Vec::<String>::new(),
        "expected an account that created no role to list none, got {:?}",
        elements(&body, "RoleName")
    );
}

/// RULE: once `CreateServiceLinkedRole` creates the role of a service, `GetRole`
/// reports it under the name AWS publishes for that service: filed under
/// `/aws-service-role/<principal>/`, with the ARN of that path and name, a trust
/// policy whose one statement lets THAT principal assume it, and the `RoleId` the
/// create answered. The name is the SERVICE's, not the spelling of a request, so
/// every ASCII-case spelling of it resolves that same record.
#[tokio::test]
async fn a_created_service_linked_role_is_reported_under_its_published_name() {
    let router = router();

    for (service_principal, published_name) in PUBLISHED_ROWS {
        // The catalog the service reads carries the documented row.
        assert!(
            PUBLISHED_SERVICE_LINKED_ROLE_NAMES
                .iter()
                .any(|(principal, name)| principal == service_principal && name == published_name),
            "case {published_name:?}: expected the catalog to carry the documented row for \
             {service_principal:?}"
        );

        let created = create_service_linked_role(&router, published_name, service_principal).await;
        assert_eq!(
            element(&created, "RoleName"),
            *published_name,
            "case {published_name:?}: expected the create to assign the published name, got {:?}",
            element(&created, "RoleName")
        );
        let created_id = element(&created, "RoleId");

        let expected_path = format!("/aws-service-role/{service_principal}/");
        let expected_arn = format!(
            "arn:aws:iam::{}:role{expected_path}{published_name}",
            account_id()
        );

        // Rows: the published spelling, lower case, upper case (IAM entity names "are
        // not distinguished by case", `CreateRole$RoleName`), and the published
        // spelling again, read after the others.
        let spellings = [
            (*published_name).to_string(),
            published_name.to_ascii_lowercase(),
            published_name.to_ascii_uppercase(),
            (*published_name).to_string(),
        ];
        for spelling in &spellings {
            let case = format!("{published_name} as {spelling}");
            let (status, body) = call(&router, "GetRole", &[("RoleName", spelling.as_str())]).await;
            assert_eq!(status, 200, "case {case:?}: expected 200, got {status}: {body}");
            assert_eq!(
                element(&body, "RoleName"),
                *published_name,
                "case {case:?}: expected the role reported under its published name, got {:?}",
                element(&body, "RoleName")
            );
            assert_eq!(
                element(&body, "Path"),
                expected_path,
                "case {case:?}: expected the service-linked role path {expected_path:?}, got {:?}",
                element(&body, "Path")
            );
            assert_eq!(
                element(&body, "Arn"),
                expected_arn,
                "case {case:?}: expected the ARN {expected_arn:?}, got {:?}",
                element(&body, "Arn")
            );
            assert_eq!(
                element(&body, "RoleId"),
                created_id,
                "case {case:?}: expected the RoleId the create answered, got {:?}",
                element(&body, "RoleId")
            );

            // The trust policy is the role's link to its service: the one statement
            // that lets THAT principal assume it.
            let trust_policy = element(&body, "AssumeRolePolicyDocument");
            let document: serde_json::Value = serde_json::from_str(&trust_policy)
                .unwrap_or_else(|error| panic!("case {case:?}: {error} in {trust_policy:?}"));
            let statement = &document["Statement"][0];
            assert_eq!(
                statement["Effect"],
                serde_json::json!("Allow"),
                "case {case:?}: expected an Allow statement, got {:?}",
                statement["Effect"]
            );
            assert_eq!(
                statement["Principal"]["Service"],
                serde_json::json!(*service_principal),
                "case {case:?}: expected the trust policy to name the service principal, got {:?}",
                statement["Principal"]["Service"]
            );
        }
    }

    // The creates are what put the roles in the account's collection.
    let (status, body) = call(&router, "ListRoles", &[]).await;
    assert_eq!(status, 200, "expected ListRoles 200, got {status}: {body}");
    let mut listed = elements(&body, "RoleName");
    listed.sort();
    let mut expected: Vec<String> = PUBLISHED_ROWS
        .iter()
        .map(|(_, published_name)| (*published_name).to_string())
        .collect();
    expected.sort();
    assert_eq!(
        listed, expected,
        "expected the account to hold exactly the created roles, got {listed:?}"
    );
}

/// RULE: a deleted service-linked role is gone: after `DeleteServiceLinkedRole` of a
/// created one, `GetRole` answers 404 `NoSuchEntity` while the deletion is in flight
/// and still once the deletion task reports `SUCCEEDED`, until a role is created under
/// that name again.
#[tokio::test]
async fn a_deleted_service_linked_role_is_not_found_once_the_deletion_completes() {
    let router = router();
    let mut submitted: Vec<(&str, String)> = Vec::new();

    for (service_principal, published_name) in PUBLISHED_ROWS {
        create_service_linked_role(&router, published_name, service_principal).await;

        let (status, body) = call(
            &router,
            "DeleteServiceLinkedRole",
            &[("RoleName", published_name)],
        )
        .await;
        assert_eq!(
            status, 200,
            "case {published_name:?}: expected the deletion to be submitted, got {status}: {body}"
        );
        assert_role_not_found(&router, published_name, published_name).await;
        submitted.push((*published_name, element(&body, "DeletionTaskId")));
    }

    tokio::time::sleep(deletion_span()).await;

    for (published_name, deletion_task_id) in &submitted {
        let (status, body) = call(
            &router,
            "GetServiceLinkedRoleDeletionStatus",
            &[("DeletionTaskId", deletion_task_id.as_str())],
        )
        .await;
        assert_eq!(
            status, 200,
            "case {published_name:?}: expected the deletion status to be reported, got \
             {status}: {body}"
        );
        assert_eq!(
            element(&body, "Status"),
            state::DELETION_TASK_STATUS_SUCCEEDED,
            "case {published_name:?}: expected the deletion to be complete, got {:?}",
            element(&body, "Status")
        );

        // Every spelling of the name: the role is gone, not merely hidden from one.
        for spelling in [
            (*published_name).to_string(),
            published_name.to_ascii_lowercase(),
            published_name.to_ascii_uppercase(),
        ] {
            assert_role_not_found(&router, published_name, &spelling).await;
        }
    }
}

/// RULE: `NoSuchEntity` (HTTP 404) answers a name no service publishes too, however
/// much it looks like one that is: near-misses of a published name are no more a role
/// than the published name itself before a create.
#[tokio::test]
async fn a_name_no_service_publishes_is_not_found() {
    let router = router();

    // Rows: near-misses of a published name (one character short, one character
    // long, the feature name split off), the name `CreateServiceLinkedRole` DERIVES
    // for a principal AWS publishes no name for, the bare prefix, a name of no
    // particular shape, and one at the longest length `roleNameType` admits (64).
    let longest = "r".repeat(64);
    let absent = [
        "AWSServiceRoleForBackupReport",
        "AWSServiceRoleForBackupReportss",
        "AWSServiceRoleForReports",
        "AWSServiceRoleForNetworkmonitor",
        "AWSServiceRoleFor",
        "nobody",
        longest.as_str(),
    ];
    for name in absent {
        assert_role_not_found(&router, name, name).await;
    }
}
