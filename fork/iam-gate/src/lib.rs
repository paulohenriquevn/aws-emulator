// SPDX-License-Identifier: CC0-1.0
#![forbid(unsafe_code)]
//! IAM for every service the fork mounts, with `EMULATOR_IAM_ENFORCE=on`.
//!
//! Upstream asks IAM only from a few services (IAM itself, Secrets Manager, ACM and part of
//! KMS); every other service serves any signed call. This gate runs in the router after
//! request authentication and asks the caller's identity-based policies whether they allow
//! `<service prefix>:<operation>`.
//!
//! What is simulated: for EC2, ECR, EKS, ElastiCache, KMS, CloudWatch Logs, RDS and S3 the
//! gate names the resources a request addresses ([`resources::resolve`]), from the resource
//! types the AWS Service Authorization Reference lists for the action and the ARN formats it
//! gives them, filled from the request: the repository an ECR body names, the cluster of an
//! EKS route, the bucket and key of an S3 address, the key a KMS `KeyId` names (an alias read
//! through the KMS store), the `DBInstanceIdentifier` of an RDS form, and so on. An action
//! the reference lists no resource type for is decided against `*`. For such a request a
//! statement counts only when its `Resource` or `NotResource` covers the ARN, and every ARN
//! the request names must be allowed, as on AWS, so an `Allow` scoped to
//! `repository/team-*` does not allow a repository outside it. Outside ECR, the values a
//! request's condition keys would take are not known, so an `Allow` counts whatever its
//! `Condition` says and a `Deny` with a `Condition` is not applied.
//!
//! An ECR call whose repository is named is decided WITH its conditions ([`IamGate::ecr_context`]):
//! the gate hands the evaluator the request's tags (`aws:RequestTag/<key>`, `aws:TagKeys`),
//! the named repository's own tags (`aws:ResourceTag/<key>`) and, for a role session, the
//! session tags (`aws:PrincipalTag/<key>`). A clause over any other key, or under an
//! operator the evaluator does not implement, leaves its statement undecided, which grants
//! nothing and still refuses. A `CreateRepository` that carries tags also needs
//! `ecr:TagResource` on the repository, as on AWS.
//!
//! For every other request (another service, or a request naming a resource the gate cannot
//! build the ARN of, logged at debug level with the reason) the decision is made on the
//! ACTION alone: an `Allow` statement
//! counts for every action it names, whatever its `Resource`, `NotResource` and `Condition`
//! say, and a `Deny` statement counts only when it applies to every resource
//! (`"Resource": "*"`) without a condition. That catches an action missing from a role's
//! policy without refusing a call a scoped grant would allow on AWS. A permissions boundary
//! is read the same way as the identity's policies.
//!
//! Who is not asked about: the account's own published credential (the emulator's
//! administrator), a request carrying no SigV4 `Authorization` header, a principal holding
//! an AWS managed policy this emulator does not carry (its grant cannot be read, as in
//! Secrets Manager's own gate), and the services that authorize their calls themselves:
//! IAM, STS, Secrets Manager and ACM.

use std::sync::Arc;
use std::time::SystemTime;

use ::emulator_server::{CredentialStore, Denied};
use ::service_com_amazonaws_ecr_amazonec2containerregistry_v20150921::state as ecr_store;
use ::service_com_amazonaws_iam_awsidentitymanagementv20100508::state as iam_store;
use ::service_com_amazonaws_kms_trentservice::state as kms_store;
use ::service_com_amazonaws_sts_awssecuritytokenservicev20110615::state as sts_store;
use ::service_common::iam_authorization::{self as iam, Decision};
use serde_json::Value;

pub mod resources;

pub use resources::{KeyDirectory, Resources};

/// The variable that turns the gate on.
pub const ENFORCE_ENV: &str = "EMULATOR_IAM_ENFORCE";

/// The signing names of the services that authorize their own calls.
const SELF_AUTHORIZING: [&str; 4] = ["iam", "sts", "secretsmanager", "acm"];

/// Whether `value` (the variable's value) turns the gate on.
pub fn enforce_enabled(value: Option<&str>) -> bool {
    value.is_some_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "on" | "1" | "true"))
}

/// The gate, over the engine whose IAM, STS and KMS stores it reads.
pub struct IamGate {
    engine: Arc<engine::InMemoryEngine>,
}

impl IamGate {
    pub fn new(engine: Arc<engine::InMemoryEngine>) -> Self {
        Self { engine }
    }
}

/// Install the gate on `router`, reading the IAM and STS stores of `engine`.
pub fn install(router: &mut ::smithy_server_runtime::MultiServiceRouter, engine: Arc<engine::InMemoryEngine>) {
    router.set_request_authorizer(Arc::new(IamGate::new(engine)));
}

const ACCESS_DENIED: Denied = Denied {
    code: "AccessDenied",
    message: "User is not authorized to perform this action because no identity-based policy allows it (EMULATOR_IAM_ENFORCE)",
};
const ACCESS_DENIED_EXCEPTION: Denied = Denied {
    code: "AccessDeniedException",
    message: ACCESS_DENIED.message,
};
const UNAUTHORIZED_OPERATION: Denied = Denied {
    code: "UnauthorizedOperation",
    message: "You are not authorized to perform this operation (EMULATOR_IAM_ENFORCE)",
};

/// The error code a refusal carries in the service's protocol: EC2's own
/// `UnauthorizedOperation`, `AccessDeniedException` for the JSON protocols, and
/// `AccessDenied` for the query and XML ones.
fn refusal(signing_name: &str) -> Denied {
    match signing_name {
        "ec2" => UNAUTHORIZED_OPERATION,
        "ecr" | "ssm" | "logs" | "events" | "kms" | "eks" | "eks-auth" | "sqs" | "wafv2" | "shield"
        | "budgets" | "pricing" => ACCESS_DENIED_EXCEPTION,
        _ => ACCESS_DENIED,
    }
}

/// The IAM action a request asks for: the service prefix and the action the operation maps
/// to. The prefix is the signing name, except where IAM names the service otherwise; an S3
/// operation is mapped where the action IAM checks for it has another name.
pub fn action_of(signing_name: &str, operation: &str) -> String {
    let prefix = match signing_name {
        "monitoring" => "cloudwatch",
        other => other,
    };
    let action = if prefix == "s3" { s3_action(operation) } else { operation };
    format!("{prefix}:{action}")
}

/// The action IAM checks for an S3 operation whose action is named otherwise (Amazon S3 User
/// Guide, "Policy actions for Amazon S3").
fn s3_action(operation: &str) -> &str {
    match operation {
        "ListObjects" | "ListObjectsV2" | "HeadBucket" => "ListBucket",
        "ListObjectVersions" => "ListBucketVersions",
        "ListBuckets" => "ListAllMyBuckets",
        "HeadObject" | "GetObjectAttributes" => "GetObject",
        "DeleteObjects" => "DeleteObject",
        "CopyObject" | "CreateMultipartUpload" | "UploadPart" | "UploadPartCopy" | "CompleteMultipartUpload" => {
            "PutObject"
        }
        "AbortMultipartUpload" => "AbortMultipartUpload",
        "ListMultipartUploads" => "ListBucketMultipartUploads",
        "ListParts" => "ListMultipartUploadParts",
        "GetBucketLifecycleConfiguration" => "GetLifecycleConfiguration",
        "PutBucketLifecycleConfiguration" | "DeleteBucketLifecycle" => "PutLifecycleConfiguration",
        "GetBucketCors" => "GetBucketCORS",
        "PutBucketCors" | "DeleteBucketCors" => "PutBucketCORS",
        "GetBucketEncryption" => "GetEncryptionConfiguration",
        "PutBucketEncryption" | "DeleteBucketEncryption" => "PutEncryptionConfiguration",
        "GetPublicAccessBlock" => "GetBucketPublicAccessBlock",
        "PutPublicAccessBlock" | "DeletePublicAccessBlock" => "PutBucketPublicAccessBlock",
        "GetBucketReplication" => "GetReplicationConfiguration",
        "PutBucketReplication" | "DeleteBucketReplication" => "PutReplicationConfiguration",
        "GetObjectLockConfiguration" => "GetBucketObjectLockConfiguration",
        "PutObjectLockConfiguration" => "PutBucketObjectLockConfiguration",
        "GetBucketAccelerateConfiguration" => "GetAccelerateConfiguration",
        "PutBucketAccelerateConfiguration" => "PutAccelerateConfiguration",
        "GetBucketNotificationConfiguration" => "GetBucketNotification",
        "PutBucketNotificationConfiguration" => "PutBucketNotification",
        "DeleteBucketTagging" => "PutBucketTagging",
        "DeleteBucketWebsite" => "DeleteBucketWebsite",
        "DeleteBucketOwnershipControls" => "PutBucketOwnershipControls",
        other => other,
    }
}

/// The Region of the SigV4 credential scope in the `Authorization` header
/// (`Credential=<key>/<date>/<region>/<service>/aws4_request`).
fn signing_region(headers: &http::HeaderMap) -> Option<String> {
    let authorization = headers.get(http::header::AUTHORIZATION)?.to_str().ok()?;
    let scope = authorization.split("Credential=").nth(1)?;
    let region = scope.split('/').nth(2)?;
    (!region.is_empty()).then(|| region.to_string())
}

/// The account field of `arn` (`arn:<partition>:<service>:<region>:<account>:...`).
fn account_of(arn: &str) -> Option<&str> {
    arn.split(':').nth(4).filter(|account| !account.is_empty())
}

/// `document` read for a request whose resource is known (see the module docs): every
/// statement keeps its `Resource` and `NotResource`, an `Allow` counts whatever its
/// `Condition` says, and a `Deny` with a `Condition` is dropped. An unreadable document is
/// answered as it is, so the evaluator reads it as it would.
pub fn resource_level(document: &str) -> String {
    let Ok(mut parsed) = serde_json::from_str::<Value>(document) else {
        return document.to_string();
    };
    let Some(statements) = parsed.get_mut("Statement") else {
        return document.to_string();
    };
    let list: Vec<Value> = match statements.take() {
        Value::Array(list) => list,
        single => vec![single],
    };
    let kept: Vec<Value> = list
        .into_iter()
        .filter_map(|mut statement| {
            let object = statement.as_object_mut()?;
            match object.get("Effect").and_then(Value::as_str) {
                Some("Allow") => {
                    object.remove("Condition");
                    Some(statement)
                }
                Some("Deny") => (!object.contains_key("Condition")).then_some(statement),
                _ => Some(statement),
            }
        })
        .collect();
    *statements = Value::Array(kept);
    parsed.to_string()
}

/// `document` read at the level of the action (see the module docs): every `Allow` applies
/// to every resource without conditions, and a `Deny` stays only when it already did. An
/// unreadable document is answered as it is, so the evaluator reads it as it would.
pub fn action_level(document: &str) -> String {
    let Ok(mut parsed) = serde_json::from_str::<Value>(document) else {
        return document.to_string();
    };
    let Some(statements) = parsed.get_mut("Statement") else {
        return document.to_string();
    };
    let list: Vec<Value> = match statements.take() {
        Value::Array(list) => list,
        single => vec![single],
    };
    let kept: Vec<Value> = list
        .into_iter()
        .filter_map(|mut statement| {
            let object = statement.as_object_mut()?;
            match object.get("Effect").and_then(Value::as_str) {
                Some("Allow") => {
                    object.remove("NotResource");
                    object.remove("Condition");
                    object.insert("Resource".to_string(), Value::String("*".to_string()));
                    Some(statement)
                }
                Some("Deny") => {
                    let everywhere = match object.get("Resource") {
                        Some(Value::String(resource)) => resource == "*",
                        Some(Value::Array(resources)) => resources.iter().any(|resource| resource == "*"),
                        _ => false,
                    };
                    (everywhere && !object.contains_key("Condition") && !object.contains_key("NotResource"))
                        .then_some(statement)
                }
                _ => Some(statement),
            }
        })
        .collect();
    *statements = Value::Array(kept);
    parsed.to_string()
}

/// The principal a request speaks for and the documents in force on it.
struct Caller {
    arn: String,
    principals: Vec<String>,
    documents: Vec<String>,
    boundary: Option<String>,
    /// The account's own published credential.
    administrator: bool,
    /// A grant this emulator cannot read (an AWS managed policy it does not carry).
    unreadable_attachment: bool,
    /// The session tags of a role session, which are its `aws:PrincipalTag/` values;
    /// `None` for a caller that is no session, whose principal tags live in IAM and are not
    /// read here.
    session_tags: Option<Vec<(String, String)>>,
}

impl IamGate {
    /// The caller the access key id speaks for, read as Secrets Manager's own gate reads it:
    /// an STS session, else the IAM user owning a long-term key, else the account.
    fn caller(&self, access_key_id: &str, credential_store: &CredentialStore) -> Option<Caller> {
        let (identity, session_tags) = match sts_store::service_state(&*self.engine) {
            Some(sts) => {
                let resolved = sts_store::resolve_request_caller(
                    &mut sts.lock(),
                    access_key_id,
                    SystemTime::now(),
                    credential_store,
                    sts_store::ambient_identity(),
                )
                .ok()?;
                let tags = resolved.kind.is_some().then_some(resolved.tags);
                (resolved.identity, tags)
            }
            None => (sts_store::ambient_identity(), None),
        };
        let mut caller = Caller {
            session_tags,
            administrator: identity.arn == sts_store::ambient_identity().arn,
            principals: vec![identity.arn.clone()],
            arn: identity.arn,
            documents: Vec::new(),
            boundary: None,
            unreadable_attachment: false,
        };
        let Some(iam) = iam_store::service_state(&*self.engine) else {
            return Some(caller);
        };
        let store = iam.lock();
        if caller.administrator {
            if let Some(user) = store
                .access_keys
                .get(access_key_id)
                .and_then(|record| store.users.get(&record.user_key))
            {
                caller.administrator = false;
                caller.arn = user.arn.clone();
                caller.principals = vec![user.arn.clone()];
            }
        }
        let identity_arn = if let Some(role_name) = ::service_common::iam_role::assumed_role_session_role_name(&caller.arn) {
            store.roles.get(&iam_store::name_key(role_name)).map(|held| held.arn.clone())
        } else if ::service_common::iam_role::user_name(&caller.arn).is_some() {
            Some(caller.arn.clone())
        } else {
            None
        };
        if let Some(identity_arn) = identity_arn {
            if identity_arn != caller.arn {
                caller.principals.push(identity_arn.clone());
            }
            if let Some(policies) = store.principal_policies(&identity_arn) {
                caller.documents = policies.documents;
                caller.unreadable_attachment = !policies.uncarried.is_empty();
            }
            caller.boundary = store.permissions_boundary_document(&identity_arn);
        }
        Some(caller)
    }
}

/// The condition context of a request whose conditions the gate decides. ECR builds it
/// ([`ecr_store::authorization::condition_context`]), the same function its own check of a
/// call reads, so the gate and the service never decide one request against two contexts.
pub use ::service_com_amazonaws_ecr_amazonec2containerregistry_v20150921::state::authorization::ConditionContext;

/// Whether `caller`'s documents allow `action` on `resource`: read against the resource when
/// it is known, at the level of the action when it is `None`. With a `context`, a known
/// resource is decided with every `Condition` the documents state, against that context.
fn decide(
    caller: &Caller,
    action: &str,
    resource: Option<&str>,
    context: Option<&ConditionContext>,
) -> Result<(), String> {
    if caller.administrator {
        return Ok(());
    }
    let (read, resource, context): (fn(&str) -> String, &str, Option<&ConditionContext>) = match resource {
        Some(resource) => match context {
            Some(context) => (str::to_string, resource, Some(context)),
            None => (resource_level, resource, None),
        },
        None => (action_level, "*", None),
    };
    let documents = iam::prepare_documents(&caller.documents.iter().map(|document| read(document)).collect::<Vec<_>>());
    let mut request = iam::Request::new(action, resource, &caller.principals);
    if let Some(context) = context {
        request = request.with_context(&context.pairs).with_published_keys(&context.published);
    }
    let outcome = iam::identity_outcome_prepared(&documents, &request);
    let missing = |outcome: &iam::Outcome| {
        if outcome.required_context_keys.is_empty() {
            String::new()
        } else {
            format!(" (undecided condition keys: {})", outcome.required_context_keys.join(", "))
        }
    };
    if outcome.decision == Decision::Denied {
        return Err(format!("an explicit deny in an identity-based policy{}", missing(&outcome)));
    }
    if !(iam::is_allowed(outcome.decision, Decision::NotStated) || caller.unreadable_attachment) {
        return Err(format!("no identity-based policy allows it{}", missing(&outcome)));
    }
    if let Some(boundary) = &caller.boundary {
        let bounded = iam::identity_outcome_prepared(&iam::prepare_documents(&[read(boundary)]), &request);
        if bounded.decision != Decision::Allowed {
            return Err(format!("the permissions boundary does not allow it{}", missing(&bounded)));
        }
    }
    Ok(())
}

/// Whether `caller`'s documents allow `action` on every resource the request names, or on the
/// action alone when the request's resources are not resolved. `context_of` answers the
/// condition context a named resource is decided against, `None` where the gate decides no
/// conditions for it.
fn decide_resources(
    caller: &Caller,
    action: &str,
    resources: &Resources,
    context_of: &dyn Fn(&str) -> Option<ConditionContext>,
) -> Result<(), String> {
    match resources {
        Resources::Named(arns) if !arns.is_empty() => arns.iter().try_for_each(|arn| {
            let context = context_of(arn);
            decide(caller, action, Some(arn.as_str()), context.as_ref()).map_err(|reason| format!("{reason} on {arn}"))
        }),
        _ => decide(caller, action, None, None),
    }
}

/// The tags an ECR request body asks to set (`tags`, as `CreateRepository` and `TagResource`
/// take them) and the keys it removes (`tagKeys`, as `UntagResource` takes them).
fn ecr_request_tags(body: &[u8]) -> (Vec<(String, String)>, Vec<String>) {
    let Ok(parsed) = serde_json::from_slice::<Value>(body) else {
        return (Vec::new(), Vec::new());
    };
    let tags = parsed
        .get("tags")
        .and_then(Value::as_array)
        .map(|tags| {
            tags.iter()
                .filter_map(|tag| {
                    let key = tag.get("Key")?.as_str()?;
                    let value = tag.get("Value").and_then(Value::as_str).unwrap_or_default();
                    Some((key.to_string(), value.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    let removed = parsed
        .get("tagKeys")
        .and_then(Value::as_array)
        .map(|keys| keys.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    (tags, removed)
}

impl IamGate {
    /// The condition context an ECR call on the repository `arn` is decided against, built by
    /// ECR itself: the tags the request sets and the keys it sets or removes, the tags the
    /// repository carries and the caller's session tags.
    fn ecr_context(
        &self,
        caller: &Caller,
        request_tags: &[(String, String)],
        removed_keys: &[String],
        arn: &str,
    ) -> ConditionContext {
        let name = arn.split_once(":repository/").map_or("", |(_, name)| name);
        ecr_store::authorization::condition_context(
            &*self.engine,
            &caller.arn,
            caller.session_tags.as_deref(),
            request_tags,
            removed_keys,
            name,
        )
    }
}

impl KeyDirectory for IamGate {
    /// The key the KMS store resolves `identifier` to in `region`, as KMS itself resolves a
    /// `KeyId`.
    fn key_arn(&self, region: &str, identifier: &str) -> Option<String> {
        let kms = kms_store::service_state(&*self.engine)?;
        let store = kms.lock();
        let arn = match store.resolve(region, identifier) {
            kms_store::KeyRef::Found(key) => Some(key.arn.clone()),
            _ => None,
        };
        arn
    }
}

impl ::smithy_server_runtime::RequestAuthorizer for IamGate {
    fn authorize(
        &self,
        parts: &http::request::Parts,
        body: &[u8],
        credential_store: &CredentialStore,
        signing_name: &str,
        operation: &str,
    ) -> Result<(), Denied> {
        if SELF_AUTHORIZING.contains(&signing_name) {
            return Ok(());
        }
        let access_key_id = ::engine::extract_akid(&parts.headers);
        if access_key_id.is_empty() {
            return Ok(());
        }
        let action = action_of(signing_name, operation);
        let Some(caller) = self.caller(&access_key_id, credential_store) else {
            tracing::warn!(%action, "refused: the session credential has expired");
            return Err(refusal(signing_name));
        };
        if caller.administrator {
            return Ok(());
        }
        let resources = match (signing_region(&parts.headers), account_of(&caller.arn)) {
            (Some(region), Some(account)) => resources::resolve(&action, operation, parts, body, &region, account, self),
            _ => Resources::Unresolved("the request's Region or the caller's account is not known".to_string()),
        };
        if let Resources::Unresolved(reason) = &resources {
            tracing::debug!(principal = %caller.arn, %action, %reason, "decided on the action alone: the request's resources are not named");
        }
        let refused = |action: &str, reason: String| {
            tracing::warn!(principal = %caller.arn, %action, ?resources, %reason, "refused by EMULATOR_IAM_ENFORCE");
            refusal(signing_name)
        };
        if signing_name != "ecr" {
            return decide_resources(&caller, &action, &resources, &|_| None).map_err(|reason| refused(&action, reason));
        }
        let (request_tags, removed_keys) = ecr_request_tags(body);
        let context_of = |arn: &str| {
            (arn != "*").then(|| self.ecr_context(&caller, &request_tags, &removed_keys, arn))
        };
        decide_resources(&caller, &action, &resources, &context_of).map_err(|reason| refused(&action, reason))?;
        // "To tag a repository when you create it, you must have permission for both the
        // ecr:CreateRepository and ecr:TagResource actions."
        if action == "ecr:CreateRepository" && !request_tags.is_empty() {
            decide_resources(&caller, "ecr:TagResource", &resources, &context_of)
                .map_err(|reason| refused("ecr:TagResource", reason))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role(documents: &[&str]) -> Caller {
        Caller {
            arn: "arn:aws:sts::000000000000:assumed-role/app/session".to_string(),
            principals: vec!["arn:aws:sts::000000000000:assumed-role/app/session".to_string()],
            documents: documents.iter().map(|document| document.to_string()).collect(),
            boundary: None,
            administrator: false,
            unreadable_attachment: false,
            session_tags: None,
        }
    }

    #[test]
    fn the_action_is_the_signing_name_and_the_operation() {
        assert_eq!(action_of("rds", "CreateDBInstance"), "rds:CreateDBInstance");
        assert_eq!(action_of("elasticloadbalancing", "DescribeTargetGroups"), "elasticloadbalancing:DescribeTargetGroups");
    }

    #[test]
    fn cloudwatch_is_named_by_its_iam_prefix() {
        assert_eq!(action_of("monitoring", "PutMetricData"), "cloudwatch:PutMetricData");
    }

    #[test]
    fn an_s3_operation_maps_to_the_action_iam_checks() {
        assert_eq!(action_of("s3", "ListObjectsV2"), "s3:ListBucket");
        assert_eq!(action_of("s3", "HeadObject"), "s3:GetObject");
        assert_eq!(action_of("s3", "PutObject"), "s3:PutObject");
    }

    #[test]
    fn a_role_without_the_action_is_refused() {
        let caller = role(&[r#"{"Statement":[{"Effect":"Allow","Action":"rds:Describe*","Resource":"*"}]}"#]);
        assert!(decide(&caller, "rds:CreateDBInstance", None, None).is_err());
    }

    #[test]
    fn a_role_with_the_action_is_allowed() {
        let caller = role(&[r#"{"Statement":[{"Effect":"Allow","Action":["rds:CreateDBInstance"],"Resource":"*"}]}"#]);
        assert!(decide(&caller, "rds:CreateDBInstance", None, None).is_ok());
    }

    #[test]
    fn a_grant_scoped_by_resource_and_condition_counts_for_its_action() {
        let caller = role(&[r#"{"Statement":{"Effect":"Allow","Action":"ec2:CreateTags","Resource":"arn:aws:ec2:*:*:security-group/*","Condition":{"Null":{"aws:RequestTag/elbv2.k8s.aws/cluster":"false"}}}}"#]);
        assert!(decide(&caller, "ec2:CreateTags", None, None).is_ok());
    }

    #[test]
    fn an_unconditional_deny_on_every_resource_wins_over_an_allow() {
        let caller = role(&[r#"{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},{"Effect":"Deny","Action":"ecr:*","Resource":"*"}]}"#]);
        assert!(decide(&caller, "ecr:DescribeRepositories", None, None).is_err());
    }

    #[test]
    fn a_scoped_deny_is_not_applied_without_its_resource() {
        let caller = role(&[r#"{"Statement":[{"Effect":"Allow","Action":"ec2:*","Resource":"*"},{"Effect":"Deny","Action":"ec2:DeleteTags","Resource":"*","Condition":{"Null":{"aws:ResourceTag/x":"true"}}}]}"#]);
        assert!(decide(&caller, "ec2:DeleteTags", None, None).is_ok());
    }

    #[test]
    fn the_administrator_needs_no_policy() {
        let mut caller = role(&[]);
        caller.administrator = true;
        assert!(decide(&caller, "rds:CreateDBInstance", None, None).is_ok());
    }

    #[test]
    fn a_boundary_without_the_action_refuses_it() {
        let mut caller = role(&[r#"{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#]);
        caller.boundary = Some(r#"{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#.to_string());
        assert!(decide(&caller, "rds:CreateDBInstance", None, None).is_err());
        assert!(decide(&caller, "s3:GetObject", None, None).is_ok());
    }

    const TENANT_REPOSITORIES: &str =
        r#"{"Statement":[{"Effect":"Allow","Action":"ecr:CreateRepository","Resource":"arn:aws:ecr:us-east-1:111122223333:repository/acme-tenants/*"}]}"#;

    #[test]
    fn a_grant_scoped_to_a_resource_allows_only_that_resource() {
        let caller = role(&[TENANT_REPOSITORIES]);
        let inside = "arn:aws:ecr:us-east-1:111122223333:repository/acme-tenants/web";
        let outside = "arn:aws:ecr:us-east-1:111122223333:repository/other/web";
        assert!(decide(&caller, "ecr:CreateRepository", Some(inside), None).is_ok());
        assert!(decide(&caller, "ecr:CreateRepository", Some(outside), None).is_err());
    }

    #[test]
    fn a_deny_scoped_to_the_resource_wins_when_the_resource_is_known() {
        let caller = role(&[r#"{"Statement":[{"Effect":"Allow","Action":"ecr:*","Resource":"*"},{"Effect":"Deny","Action":"ecr:DeleteRepository","Resource":"arn:aws:ecr:*:*:repository/prod/*"}]}"#]);
        assert!(decide(&caller, "ecr:DeleteRepository", Some("arn:aws:ecr:us-east-1:111122223333:repository/prod/api"), None).is_err());
        assert!(decide(&caller, "ecr:DeleteRepository", Some("arn:aws:ecr:us-east-1:111122223333:repository/dev/api"), None).is_ok());
    }

    #[test]
    fn every_resource_a_request_names_must_be_allowed() {
        let caller = role(&[TENANT_REPOSITORIES]);
        let inside = "arn:aws:ecr:us-east-1:111122223333:repository/acme-tenants/web".to_string();
        let outside = "arn:aws:ecr:us-east-1:111122223333:repository/other/web".to_string();
        assert!(decide_resources(&caller, "ecr:CreateRepository", &Resources::Named(vec![inside.clone()]), &|_| None).is_ok());
        assert!(decide_resources(&caller, "ecr:CreateRepository", &Resources::Named(vec![inside, outside]), &|_| None).is_err());
    }

    #[test]
    fn an_unresolved_request_is_decided_on_its_action() {
        let caller = role(&[TENANT_REPOSITORIES]);
        let unresolved = Resources::Unresolved("no repository named".to_string());
        assert!(decide_resources(&caller, "ecr:CreateRepository", &unresolved, &|_| None).is_ok());
        assert!(decide_resources(&caller, "ecr:DeleteRepository", &unresolved, &|_| None).is_err());
    }

    #[test]
    fn an_action_on_no_resource_type_needs_a_grant_on_every_resource() {
        let caller = role(&[TENANT_REPOSITORIES, r#"{"Statement":[{"Effect":"Allow","Action":"ecr:GetAuthorizationToken","Resource":"*"}]}"#]);
        let everywhere = Resources::Named(vec!["*".to_string()]);
        assert!(decide_resources(&caller, "ecr:GetAuthorizationToken", &everywhere, &|_| None).is_ok());
        assert!(decide_resources(&caller, "ecr:CreateRepository", &everywhere, &|_| None).is_err());
    }

    #[test]
    fn the_region_is_read_from_the_credential_scope() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_static("AWS4-HMAC-SHA256 Credential=AKID/20260101/eu-west-1/ecr/aws4_request, SignedHeaders=host, Signature=0"),
        );
        assert_eq!(signing_region(&headers).as_deref(), Some("eu-west-1"));
        assert_eq!(signing_region(&http::HeaderMap::new()), None);
    }

    #[test]
    fn only_on_and_its_spellings_turn_the_gate_on() {
        assert!(enforce_enabled(Some("on")));
        assert!(enforce_enabled(Some("1")));
        assert!(!enforce_enabled(Some("off")));
        assert!(!enforce_enabled(None));
    }
}
