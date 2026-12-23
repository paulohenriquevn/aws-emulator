// SPDX-License-Identifier: CC0-1.0

//! With `EMULATOR_IAM_ENFORCE=on`, a call signed by an assumed role passes only when the
//! role's identity-based policies allow its action (`fork/iam-gate`), on the resource it
//! addresses where the gate can name it, while the emulator's own credential passes without
//! any policy, as the account's root credentials do on AWS.
//!
//! The router runs with signature checks off, so a request is signed with the session's
//! access key id alone.
//!
//! Each service whose resources the gate names (S3, KMS, EKS, RDS, ElastiCache, CloudWatch
//! Logs, EC2, beside ECR) has a case where a grant scoped to some of its resources allows a
//! call on a resource inside the scope and refuses the same call on one outside it, in that
//! service's own error format.

use aws_emulator_fork_router::{build_services, InMemoryEngine};
use bytes::Bytes;
use serde_json::{json, Value};
use smithy_server_runtime::MultiServiceRouter;
use std::sync::Arc;

const REGION: &str = "us-east-1";
const ADMINISTRATOR_KEY: &str = "AKIDEXAMPLE";

/// Assembling the router needs a larger stack than a test thread has (see main.rs).
const ROUTER_STACK_SIZE: usize = 64 * 1024 * 1024;

fn on_enforcing_router(case: impl FnOnce(MultiServiceRouter) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>> + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(ROUTER_STACK_SIZE)
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_stack_size(ROUTER_STACK_SIZE)
                .enable_all()
                .build()
                .expect("a tokio runtime");
            // Every case of this binary turns the gate on, so the process-wide write is the
            // same value whichever case runs first.
            std::env::set_var(aws_emulator_fork_iam_gate::ENFORCE_ENV, "on");
            let mut router = build_services(Arc::new(InMemoryEngine::new()));
            router.set_request_authentication(false);
            runtime.block_on(case(router));
        })
        .expect("spawn the router thread")
        .join()
        .expect("the case passes");
}

fn authorization(access_key_id: &str, service: &str) -> String {
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/20260101/{REGION}/{service}/aws4_request, \
         SignedHeaders=host, Signature=0000"
    )
}

fn urlencode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (byte as char).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// One form-encoded query call; answers the status and the body.
async fn query(
    router: &MultiServiceRouter,
    access_key_id: &str,
    service: &str,
    host: &str,
    action: &str,
    version: &str,
    params: &[(&str, &str)],
) -> (u16, String) {
    let mut body = format!("Action={action}&Version={version}");
    for (key, value) in params {
        body.push_str(&format!("&{key}={}", urlencode(value)));
    }
    let request = http::Request::builder()
        .method("POST")
        .uri(format!("https://{host}/"))
        .header("host", host)
        .header("authorization", authorization(access_key_id, service))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Bytes::from(body))
        .expect("a well-formed request");
    let response = router.dispatch(request).await;
    (response.status().as_u16(), String::from_utf8_lossy(response.body()).into_owned())
}

async fn iam(router: &MultiServiceRouter, action: &str, params: &[(&str, &str)]) -> String {
    let (status, body) = query(router, ADMINISTRATOR_KEY, "iam", "iam.amazonaws.com", action, "2010-05-08", params).await;
    assert_eq!(status, 200, "{action}: {body}");
    body
}

fn element(xml: &str, name: &str) -> String {
    xml.split(&format!("<{name}>"))
        .nth(1)
        .and_then(|rest| rest.split(&format!("</{name}>")).next())
        .unwrap_or_else(|| panic!("no <{name}> in {xml}"))
        .to_string()
}

async fn describe_db_instances(router: &MultiServiceRouter, access_key_id: &str) -> (u16, String) {
    query(router, access_key_id, "rds", &format!("rds.{REGION}.amazonaws.com"), "DescribeDBInstances", "2014-10-31", &[]).await
}

async fn describe_repositories(router: &MultiServiceRouter, access_key_id: &str) -> (u16, String) {
    let request = http::Request::builder()
        .method("POST")
        .uri("/")
        .header("host", format!("api.ecr.{REGION}.amazonaws.com"))
        .header("authorization", authorization(access_key_id, "ecr"))
        .header("content-type", "application/x-amz-json-1.1")
        .header("x-amz-target", "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories")
        .body(Bytes::from("{}"))
        .expect("a well-formed request");
    let response = router.dispatch(request).await;
    (response.status().as_u16(), String::from_utf8_lossy(response.body()).into_owned())
}

async fn create_repository(router: &MultiServiceRouter, access_key_id: &str, repository: &str) -> (u16, String) {
    let request = http::Request::builder()
        .method("POST")
        .uri("/")
        .header("host", format!("api.ecr.{REGION}.amazonaws.com"))
        .header("authorization", authorization(access_key_id, "ecr"))
        .header("content-type", "application/x-amz-json-1.1")
        .header("x-amz-target", "AmazonEC2ContainerRegistry_V20150921.CreateRepository")
        .body(Bytes::from(json!({"repositoryName": repository}).to_string()))
        .expect("a well-formed request");
    let response = router.dispatch(request).await;
    (response.status().as_u16(), String::from_utf8_lossy(response.body()).into_owned())
}

async fn get_role(router: &MultiServiceRouter, access_key_id: &str, role_name: &str) -> (u16, String) {
    query(router, access_key_id, "iam", "iam.amazonaws.com", "GetRole", "2010-05-08", &[("RoleName", role_name)]).await
}

/// A role `name` with the inline policy `policy`, and the access key id of a session of it.
async fn session_of(router: &MultiServiceRouter, name: &str, policy: serde_json::Value) -> String {
    let trust = json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]
    });
    let created = iam(router, "CreateRole", &[("RoleName", name), ("AssumeRolePolicyDocument", &trust.to_string())]).await;
    iam(router, "PutRolePolicy", &[("RoleName", name), ("PolicyName", "inline"), ("PolicyDocument", &policy.to_string())]).await;
    let role_arn = element(&created, "Arn");
    let (status, body) = query(
        router,
        ADMINISTRATOR_KEY,
        "sts",
        &format!("sts.{REGION}.amazonaws.com"),
        "AssumeRole",
        "2011-06-15",
        &[("RoleArn", &role_arn), ("RoleSessionName", "gate")],
    )
    .await;
    assert_eq!(status, 200, "AssumeRole: {body}");
    element(&body, "AccessKeyId")
}

fn allow(action: &str) -> serde_json::Value {
    json!({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]})
}

#[test]
fn a_role_without_the_action_is_refused() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let key = session_of(&router, "no-rds", allow("s3:ListAllMyBuckets")).await;

            let (status, body) = describe_db_instances(&router, &key).await;

            assert_eq!(status, 403, "{body}");
            assert!(body.contains("AccessDenied"), "{body}");
        })
    });
}

#[test]
fn a_role_allowed_the_action_passes() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let key = session_of(&router, "rds-reader", allow("rds:DescribeDBInstances")).await;

            let (status, body) = describe_db_instances(&router, &key).await;

            assert_eq!(status, 200, "{body}");
        })
    });
}

#[test]
fn an_explicit_deny_wins_over_an_allow_of_everything() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let policy = json!({
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "*", "Resource": "*"},
                    {"Effect": "Deny", "Action": "ecr:*", "Resource": "*"}
                ]
            });
            let key = session_of(&router, "no-ecr", policy).await;

            let (status, body) = describe_repositories(&router, &key).await;

            assert_eq!(status, 403, "{body}");
            assert!(body.contains("AccessDenied"), "{body}");
        })
    });
}

#[test]
fn the_emulator_credential_needs_no_policy() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let (status, body) = describe_db_instances(&router, ADMINISTRATOR_KEY).await;

            assert_eq!(status, 200, "{body}");
        })
    });
}

#[test]
fn a_grant_scoped_to_a_repository_prefix_refuses_a_repository_outside_it() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let policy = json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "ecr:CreateRepository",
                    "Resource": format!("arn:aws:ecr:{REGION}:*:repository/acme-tenants/*")
                }]
            });
            let key = session_of(&router, "tenant-repositories", policy).await;

            let (inside, inside_body) = create_repository(&router, &key, "acme-tenants/web").await;
            let (outside, outside_body) = create_repository(&router, &key, "other/web").await;

            assert_eq!(inside, 200, "{inside_body}");
            assert_eq!(outside, 403, "{outside_body}");
            assert!(outside_body.contains("AccessDenied"), "{outside_body}");
        })
    });
}

#[test]
fn a_role_without_get_role_on_service_linked_roles_is_refused() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let policy = json!({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "iam:GetRole", "Resource": "arn:aws:iam::*:role/app-*"}]
            });
            let key = session_of(&router, "app-reader", policy).await;
            iam(&router, "CreateServiceLinkedRole", &[("AWSServiceName", "elasticloadbalancing.amazonaws.com")]).await;

            let (own, own_body) = get_role(&router, &key, "app-reader").await;
            let (linked, linked_body) = get_role(&router, &key, "AWSServiceRoleForElasticLoadBalancing").await;

            assert_eq!(own, 200, "{own_body}");
            assert_eq!(linked, 403, "{linked_body}");
            assert!(linked_body.contains("AccessDenied"), "{linked_body}");
        })
    });
}

/// One request; answers the status, and the `x-amzn-ErrorType` header (where a REST JSON
/// refusal names its code) followed by the body.
async fn send(router: &MultiServiceRouter, request: http::Request<Bytes>) -> (u16, String) {
    let response = router.dispatch(request).await;
    let error_type = response
        .headers()
        .get("x-amzn-errortype")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    (response.status().as_u16(), format!("{error_type} {}", String::from_utf8_lossy(response.body())))
}

/// One JSON 1.1 call (`X-Amz-Target`), as KMS and CloudWatch Logs take them.
async fn json_call(
    router: &MultiServiceRouter,
    access_key_id: &str,
    service: &str,
    target: &str,
    input: &Value,
) -> (u16, String) {
    let request = http::Request::builder()
        .method("POST")
        .uri("/")
        .header("host", format!("{service}.{REGION}.amazonaws.com"))
        .header("authorization", authorization(access_key_id, service))
        .header("content-type", "application/x-amz-json-1.1")
        .header("x-amz-target", target)
        .body(Bytes::from(input.to_string()))
        .expect("a well-formed request");
    send(router, request).await
}

/// One REST call to `host` at `path`, as S3 and EKS take them.
async fn rest_call(
    router: &MultiServiceRouter,
    access_key_id: &str,
    service: &str,
    method: &str,
    host: &str,
    path: &str,
    body: &str,
) -> (u16, String) {
    let request = http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", host)
        .header("authorization", authorization(access_key_id, service))
        .header("content-type", "application/json")
        .body(Bytes::from(body.to_string()))
        .expect("a well-formed request");
    send(router, request).await
}

fn allow_on(actions: &[&str], resources: &[&str]) -> Value {
    json!({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resources}]})
}

fn parsed(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|error| panic!("{error}: {body}"))
}

async fn encrypt(router: &MultiServiceRouter, access_key_id: &str, key_id: &str) -> (u16, String) {
    json_call(router, access_key_id, "kms", "TrentService.Encrypt", &json!({"KeyId": key_id, "Plaintext": "aGVsbG8="})).await
}

async fn describe_db_instance(router: &MultiServiceRouter, access_key_id: &str, instance: &str) -> (u16, String) {
    let host = format!("rds.{REGION}.amazonaws.com");
    query(router, access_key_id, "rds", &host, "DescribeDBInstances", "2014-10-31", &[("DBInstanceIdentifier", instance)]).await
}

async fn create_cache_parameter_group(router: &MultiServiceRouter, access_key_id: &str, group: &str) -> (u16, String) {
    let host = format!("elasticache.{REGION}.amazonaws.com");
    let params = [("CacheParameterGroupName", group), ("CacheParameterGroupFamily", "redis7"), ("Description", "gate")];
    query(router, access_key_id, "elasticache", &host, "CreateCacheParameterGroup", "2015-02-02", &params).await
}

async fn ec2(router: &MultiServiceRouter, access_key_id: &str, action: &str, params: &[(&str, &str)]) -> (u16, String) {
    query(router, access_key_id, "ec2", &format!("ec2.{REGION}.amazonaws.com"), action, "2016-11-15", params).await
}

/// A VPC, created with the emulator's own credential.
async fn vpc(router: &MultiServiceRouter) -> String {
    let (status, body) = ec2(router, ADMINISTRATOR_KEY, "CreateVpc", &[("CidrBlock", "10.42.0.0/16")]).await;
    assert_eq!(status, 200, "CreateVpc: {body}");
    element(&body, "vpcId")
}

#[test]
fn a_grant_scoped_to_a_bucket_prefix_refuses_a_bucket_outside_it() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let path_style = format!("s3.{REGION}.amazonaws.com");
            for bucket in ["acme-a", "other-b"] {
                let (created, created_body) = rest_call(&router, ADMINISTRATOR_KEY, "s3", "PUT", &path_style, &format!("/{bucket}"), "").await;
                assert_eq!(created, 200, "CreateBucket {bucket}: {created_body}");
                let (put, put_body) =
                    rest_call(&router, ADMINISTRATOR_KEY, "s3", "PUT", &path_style, &format!("/{bucket}/report.txt"), "hello").await;
                assert_eq!(put, 200, "PutObject {bucket}: {put_body}");
            }
            let policy = allow_on(&["s3:GetObject", "s3:ListBucket"], &["arn:aws:s3:::acme-*", "arn:aws:s3:::acme-*/*"]);
            let key = session_of(&router, "acme-reader", policy).await;

            let (listed, listed_body) = rest_call(&router, &key, "s3", "GET", &path_style, "/acme-a?list-type=2", "").await;
            let (listed_outside, listed_outside_body) =
                rest_call(&router, &key, "s3", "GET", &path_style, "/other-b?list-type=2", "").await;
            let (read, read_body) =
                rest_call(&router, &key, "s3", "GET", &format!("acme-a.s3.{REGION}.amazonaws.com"), "/report.txt", "").await;
            let (read_outside, read_outside_body) =
                rest_call(&router, &key, "s3", "GET", &format!("other-b.s3.{REGION}.amazonaws.com"), "/report.txt", "").await;

            assert_eq!(listed, 200, "{listed_body}");
            assert_eq!(read, 200, "{read_body}");
            assert_eq!(listed_outside, 403, "{listed_outside_body}");
            assert!(listed_outside_body.contains("AccessDenied"), "{listed_outside_body}");
            assert_eq!(read_outside, 403, "{read_outside_body}");
            assert!(read_outside_body.contains("AccessDenied"), "{read_outside_body}");
        })
    });
}

#[test]
fn a_grant_scoped_to_one_kms_key_refuses_another_key_and_allows_an_alias_of_its_key() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let mut keys = Vec::new();
            for _ in 0..2 {
                let (status, body) = json_call(&router, ADMINISTRATOR_KEY, "kms", "TrentService.CreateKey", &json!({})).await;
                assert_eq!(status, 200, "CreateKey: {body}");
                let metadata = parsed(&body)["KeyMetadata"].clone();
                keys.push((metadata["KeyId"].as_str().expect("a key id").to_string(), metadata["Arn"].as_str().expect("a key ARN").to_string()));
            }
            let ((allowed_id, allowed_arn), (other_id, _)) = (keys[0].clone(), keys[1].clone());
            let (aliased, aliased_body) = json_call(
                &router,
                ADMINISTRATOR_KEY,
                "kms",
                "TrentService.CreateAlias",
                &json!({"AliasName": "alias/acme-payments", "TargetKeyId": allowed_id}),
            )
            .await;
            assert_eq!(aliased, 200, "CreateAlias: {aliased_body}");
            let key = session_of(&router, "acme-encrypter", allow_on(&["kms:Encrypt"], &[allowed_arn.as_str()])).await;

            let (own, own_body) = encrypt(&router, &key, &allowed_id).await;
            let (through_alias, through_alias_body) = encrypt(&router, &key, "alias/acme-payments").await;
            let (other, other_body) = encrypt(&router, &key, &other_id).await;

            assert_eq!(own, 200, "{own_body}");
            assert_eq!(through_alias, 200, "{through_alias_body}");
            // The status is left out: the AWS KMS API Reference's generic "Common Error Types"
            // gives 403 for AccessDeniedException, while this emulator's KMS crate answers 400,
            // and which one KMS sends for a refused Encrypt is not settled here.
            assert!(other == 400 || other == 403, "{other_body}");
            assert!(other_body.contains("AccessDeniedException"), "{other_body}");
        })
    });
}

#[test]
fn a_grant_scoped_to_a_cluster_prefix_refuses_a_cluster_outside_it() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let vpc = vpc(&router).await;
            let mut subnets = Vec::new();
            for (cidr, zone) in [("10.42.1.0/24", "us-east-1a"), ("10.42.2.0/24", "us-east-1b")] {
                let (status, body) =
                    ec2(&router, ADMINISTRATOR_KEY, "CreateSubnet", &[("VpcId", vpc.as_str()), ("CidrBlock", cidr), ("AvailabilityZone", zone)]).await;
                assert_eq!(status, 200, "CreateSubnet: {body}");
                subnets.push(element(&body, "subnetId"));
            }
            let trust = json!({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"}, "Action": "sts:AssumeRole"}]
            });
            let cluster_role =
                element(&iam(&router, "CreateRole", &[("RoleName", "acme-cluster"), ("AssumeRolePolicyDocument", trust.to_string().as_str())]).await, "Arn");
            let eks_host = format!("eks.{REGION}.amazonaws.com");
            for cluster in ["acme-a", "other-b"] {
                let input = json!({"name": cluster, "roleArn": cluster_role, "resourcesVpcConfig": {"subnetIds": subnets}});
                let (status, body) = rest_call(&router, ADMINISTRATOR_KEY, "eks", "POST", &eks_host, "/clusters", &input.to_string()).await;
                assert_eq!(status, 200, "CreateCluster {cluster}: {body}");
            }
            let policy = allow_on(&["eks:DescribeCluster"], &[format!("arn:aws:eks:{REGION}:*:cluster/acme-*").as_str()]);
            let key = session_of(&router, "acme-cluster-reader", policy).await;

            let (inside, inside_body) = rest_call(&router, &key, "eks", "GET", &eks_host, "/clusters/acme-a", "").await;
            let (outside, outside_body) = rest_call(&router, &key, "eks", "GET", &eks_host, "/clusters/other-b", "").await;

            assert_eq!(inside, 200, "{inside_body}");
            assert_eq!(outside, 403, "{outside_body}");
            assert!(outside_body.contains("AccessDeniedException"), "{outside_body}");
        })
    });
}

#[test]
fn a_grant_scoped_to_a_db_instance_prefix_refuses_an_instance_outside_it() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let rds_host = format!("rds.{REGION}.amazonaws.com");
            for instance in ["acme-a", "other-b"] {
                let (status, body) = query(
                    &router,
                    ADMINISTRATOR_KEY,
                    "rds",
                    &rds_host,
                    "CreateDBInstance",
                    "2014-10-31",
                    &[("DBInstanceIdentifier", instance), ("Engine", "mysql"), ("DBInstanceClass", "db.m5.large")],
                )
                .await;
                assert_eq!(status, 200, "CreateDBInstance {instance}: {body}");
            }
            let policy = allow_on(&["rds:DescribeDBInstances"], &[format!("arn:aws:rds:{REGION}:*:db:acme-*").as_str()]);
            let key = session_of(&router, "acme-db-reader", policy).await;

            let (inside, inside_body) = describe_db_instance(&router, &key, "acme-a").await;
            let (outside, outside_body) = describe_db_instance(&router, &key, "other-b").await;

            assert_eq!(inside, 200, "{inside_body}");
            assert_eq!(outside, 403, "{outside_body}");
            assert!(outside_body.contains("AccessDenied"), "{outside_body}");
        })
    });
}

#[test]
fn a_grant_scoped_to_a_cache_parameter_group_prefix_refuses_a_group_outside_it() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let policy = allow_on(
                &["elasticache:CreateCacheParameterGroup"],
                &[format!("arn:aws:elasticache:{REGION}:*:parametergroup:acme-*").as_str()],
            );
            let key = session_of(&router, "acme-cache-admin", policy).await;

            let (inside, inside_body) = create_cache_parameter_group(&router, &key, "acme-a").await;
            let (outside, outside_body) = create_cache_parameter_group(&router, &key, "other-b").await;

            assert_eq!(inside, 200, "{inside_body}");
            assert_eq!(outside, 403, "{outside_body}");
            assert!(outside_body.contains("AccessDenied"), "{outside_body}");
        })
    });
}

#[test]
fn a_grant_scoped_to_a_log_group_prefix_refuses_a_log_group_outside_it() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let policy = allow_on(&["logs:CreateLogGroup"], &[format!("arn:aws:logs:{REGION}:*:log-group:acme-*").as_str()]);
            let key = session_of(&router, "acme-logger", policy).await;

            let (inside, inside_body) =
                json_call(&router, &key, "logs", "Logs_20140328.CreateLogGroup", &json!({"logGroupName": "acme-a"})).await;
            let (outside, outside_body) =
                json_call(&router, &key, "logs", "Logs_20140328.CreateLogGroup", &json!({"logGroupName": "other-b"})).await;

            assert_eq!(inside, 200, "{inside_body}");
            // The status is left out, as for KMS: the CloudWatch Logs crate answers its own
            // refusal with 400, the gate with 403.
            assert!(outside == 400 || outside == 403, "{outside_body}");
            assert!(outside_body.contains("AccessDeniedException"), "{outside_body}");
        })
    });
}

#[test]
fn a_grant_scoped_to_one_security_group_refuses_another() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let vpc = vpc(&router).await;
            let mut groups = Vec::new();
            for name in ["acme-a", "other-b"] {
                let (status, body) = ec2(
                    &router,
                    ADMINISTRATOR_KEY,
                    "CreateSecurityGroup",
                    &[("GroupName", name), ("GroupDescription", "gate"), ("VpcId", vpc.as_str())],
                )
                .await;
                assert_eq!(status, 200, "CreateSecurityGroup {name}: {body}");
                groups.push(element(&body, "groupId"));
            }
            let policy = allow_on(&["ec2:DeleteSecurityGroup"], &[format!("arn:aws:ec2:{REGION}:*:security-group/{}", groups[0]).as_str()]);
            let key = session_of(&router, "acme-network-admin", policy).await;

            let (outside, outside_body) = ec2(&router, &key, "DeleteSecurityGroup", &[("GroupId", groups[1].as_str())]).await;
            let (inside, inside_body) = ec2(&router, &key, "DeleteSecurityGroup", &[("GroupId", groups[0].as_str())]).await;

            assert_eq!(inside, 200, "{inside_body}");
            assert_eq!(outside, 403, "{outside_body}");
            assert!(outside_body.contains("UnauthorizedOperation"), "{outside_body}");
        })
    });
}

// ---------------------------------------------------------------------------
// ECR conditions: the gate hands the evaluator the request's condition context
// (`aws:RequestTag/`, `aws:TagKeys`, `aws:ResourceTag/`, `aws:PrincipalTag/`), so a
// `Condition` decides an ECR call instead of being dropped, and a clause over a key the
// gate does not model refuses rather than grants.
// ---------------------------------------------------------------------------

const TENANT_KEY: &str = "loopscale:tenant";
const PROJECT_KEY: &str = "loopscale:project-id";

/// One ECR call; answers the status and the body.
async fn ecr(router: &MultiServiceRouter, access_key_id: &str, operation: &str, input: &Value) -> (u16, String) {
    let request = http::Request::builder()
        .method("POST")
        .uri("/")
        .header("host", format!("api.ecr.{REGION}.amazonaws.com"))
        .header("authorization", authorization(access_key_id, "ecr"))
        .header("content-type", "application/x-amz-json-1.1")
        .header("x-amz-target", format!("AmazonEC2ContainerRegistry_V20150921.{operation}"))
        .body(Bytes::from(input.to_string()))
        .expect("a well-formed request");
    let response = router.dispatch(request).await;
    (response.status().as_u16(), String::from_utf8_lossy(response.body()).into_owned())
}

fn ecr_tags(tags: &[(&str, &str)]) -> Value {
    Value::Array(tags.iter().map(|(key, value)| json!({"Key": key, "Value": value})).collect())
}

fn repository_arn(name: &str) -> String {
    format!("arn:aws:ecr:{REGION}:{}:repository/{name}", engine::emulator_account_id())
}

/// A repository the emulator's own credential creates, carrying `tags`.
async fn seeded_repository(router: &MultiServiceRouter, name: &str, tags: &[(&str, &str)]) {
    let (status, body) =
        ecr(router, ADMINISTRATOR_KEY, "CreateRepository", &json!({"repositoryName": name, "tags": ecr_tags(tags)})).await;
    assert_eq!(status, 200, "seeding {name}: {body}");
}

/// A role `name` with the inline policy `policy`, and the access key id of a session of it
/// carrying the session tags `tags`.
async fn tagged_session_of(router: &MultiServiceRouter, name: &str, policy: Value, tags: &[(&str, &str)]) -> String {
    let trust = json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": ["sts:AssumeRole", "sts:TagSession"]}]
    });
    let created = iam(router, "CreateRole", &[("RoleName", name), ("AssumeRolePolicyDocument", &trust.to_string())]).await;
    iam(router, "PutRolePolicy", &[("RoleName", name), ("PolicyName", "inline"), ("PolicyDocument", &policy.to_string())]).await;
    let role_arn = element(&created, "Arn");
    let mut params: Vec<(String, String)> =
        vec![("RoleArn".to_string(), role_arn), ("RoleSessionName".to_string(), "gate".to_string())];
    for (at, (key, value)) in tags.iter().enumerate() {
        params.push((format!("Tags.member.{}.Key", at + 1), key.to_string()));
        params.push((format!("Tags.member.{}.Value", at + 1), value.to_string()));
    }
    let borrowed: Vec<(&str, &str)> = params.iter().map(|(key, value)| (key.as_str(), value.as_str())).collect();
    let (status, body) =
        query(router, ADMINISTRATOR_KEY, "sts", &format!("sts.{REGION}.amazonaws.com"), "AssumeRole", "2011-06-15", &borrowed)
            .await;
    assert_eq!(status, 200, "AssumeRole: {body}");
    element(&body, "AccessKeyId")
}

/// The policy a tenant session holds: it creates, tags and deletes repositories only under
/// its own tenant's path, only with the two owner tags, only naming its own tenant, and
/// deletes only a repository whose tenant tag is its own.
fn tenant_session_policy() -> Value {
    let own_path = format!("arn:aws:ecr:{REGION}:*:repository/acme-tenants/${{aws:PrincipalTag/{TENANT_KEY}}}/*");
    json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["ecr:CreateRepository", "ecr:TagResource"],
                "Resource": own_path,
                "Condition": {
                    "StringEquals": {format!("aws:RequestTag/{TENANT_KEY}"): format!("${{aws:PrincipalTag/{TENANT_KEY}}}")},
                    "Null": {format!("aws:RequestTag/{PROJECT_KEY}"): "false"},
                    "ForAllValues:StringEquals": {"aws:TagKeys": [TENANT_KEY, PROJECT_KEY]}
                }
            },
            {
                "Effect": "Allow",
                "Action": ["ecr:DeleteRepository", "ecr:ListTagsForResource"],
                "Resource": own_path,
                "Condition": {
                    "StringEquals": {format!("aws:ResourceTag/{TENANT_KEY}"): format!("${{aws:PrincipalTag/{TENANT_KEY}}}")}
                }
            }
        ]
    })
}

#[test]
fn a_tenant_session_creates_a_repository_only_under_its_own_path_with_its_own_owner_tags() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let key = tagged_session_of(&router, "tenant-a-create", tenant_session_policy(), &[(TENANT_KEY, "tn-a")]).await;
            let owner = [(TENANT_KEY, "tn-a"), (PROJECT_KEY, "proj-0001")];
            let rows: &[(&str, &str, &[(&str, &str)], u16)] = &[
                ("its own path with its own owner tags", "acme-tenants/tn-a/proj-0001/web", &owner, 200),
                ("another tenant's path", "acme-tenants/tn-b/proj-0001/web", &owner, 403),
                ("a tenant tag naming another tenant", "acme-tenants/tn-a/proj-0002/web", &[(TENANT_KEY, "tn-b"), (PROJECT_KEY, "proj-0002")], 403),
                ("no project tag", "acme-tenants/tn-a/proj-0003/web", &[(TENANT_KEY, "tn-a")], 403),
                ("a tag key beyond the owner tags", "acme-tenants/tn-a/proj-0004/web", &[(TENANT_KEY, "tn-a"), (PROJECT_KEY, "proj-0004"), ("cost-center", "x")], 403),
                ("no tags at all", "acme-tenants/tn-a/proj-0005/web", &[], 403),
            ];
            for (case, name, tags, expected) in rows {
                let (status, body) =
                    ecr(&router, &key, "CreateRepository", &json!({"repositoryName": name, "tags": ecr_tags(tags)})).await;
                assert_eq!(status, *expected, "case {case}: {body}");
                if *expected == 403 {
                    assert!(body.contains("AccessDenied"), "case {case}: {body}");
                }
            }
        })
    });
}

#[test]
fn a_tenant_session_deletes_only_a_repository_whose_tenant_tag_is_its_own() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            seeded_repository(&router, "acme-tenants/tn-a/proj-0001/web", &[(TENANT_KEY, "tn-a"), (PROJECT_KEY, "proj-0001")]).await;
            seeded_repository(&router, "acme-tenants/tn-a/proj-0002/web", &[(TENANT_KEY, "tn-b"), (PROJECT_KEY, "proj-0002")]).await;
            seeded_repository(&router, "acme-tenants/tn-a/proj-0003/web", &[]).await;
            seeded_repository(&router, "acme-tenants/tn-b/proj-0004/web", &[(TENANT_KEY, "tn-b"), (PROJECT_KEY, "proj-0004")]).await;
            let key = tagged_session_of(&router, "tenant-a-delete", tenant_session_policy(), &[(TENANT_KEY, "tn-a")]).await;
            let rows: &[(&str, &str, u16)] = &[
                ("its own path carrying another tenant's tag", "acme-tenants/tn-a/proj-0002/web", 403),
                ("its own path carrying no tenant tag", "acme-tenants/tn-a/proj-0003/web", 403),
                ("another tenant's repository", "acme-tenants/tn-b/proj-0004/web", 403),
                ("its own repository", "acme-tenants/tn-a/proj-0001/web", 200),
            ];
            for (case, name, expected) in rows {
                // ListTagsForResource is bound to the same tag as the delete: read before the
                // delete, so the case the session may delete shows it may also read the tags.
                let (listed, listed_body) =
                    ecr(&router, &key, "ListTagsForResource", &json!({"resourceArn": repository_arn(name)})).await;
                assert_eq!(listed, *expected, "case {case}: ListTagsForResource: {listed_body}");
                let (status, body) = ecr(&router, &key, "DeleteRepository", &json!({"repositoryName": name, "force": true})).await;
                assert_eq!(status, *expected, "case {case}: {body}");
                let still_there = *expected == 403;
                if still_there {
                    let (admin, admin_body) =
                        ecr(&router, ADMINISTRATOR_KEY, "DescribeRepositories", &json!({"repositoryNames": [name]})).await;
                    assert_eq!(admin, 200, "case {case}: the refused delete removed {name}: {admin_body}");
                }
            }
        })
    });
}

#[test]
fn creating_a_repository_with_tags_also_needs_tag_resource() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let prefix = format!("arn:aws:ecr:{REGION}:*:repository/acme-tenants/*");
            let create_only = tagged_session_of(&router, "create-only", allow_on(&["ecr:CreateRepository"], &[&prefix]), &[]).await;
            let create_and_tag = tagged_session_of(
                &router,
                "create-and-tag",
                allow_on(&["ecr:CreateRepository", "ecr:TagResource"], &[&prefix]),
                &[],
            )
            .await;
            let tags = ecr_tags(&[(TENANT_KEY, "tn-a")]);

            let (untagged, untagged_body) =
                ecr(&router, &create_only, "CreateRepository", &json!({"repositoryName": "acme-tenants/untagged"})).await;
            let (tagged, tagged_body) =
                ecr(&router, &create_only, "CreateRepository", &json!({"repositoryName": "acme-tenants/tagged", "tags": tags})).await;
            let (granted, granted_body) = ecr(
                &router,
                &create_and_tag,
                "CreateRepository",
                &json!({"repositoryName": "acme-tenants/granted", "tags": tags}),
            )
            .await;

            assert_eq!(untagged, 200, "{untagged_body}");
            assert_eq!(tagged, 403, "a create with tags and no ecr:TagResource: {tagged_body}");
            assert!(tagged_body.contains("AccessDenied"), "{tagged_body}");
            assert_eq!(granted, 200, "{granted_body}");
        })
    });
}

#[test]
fn a_string_like_request_tag_clause_decides_the_create() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let policy = json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": ["ecr:CreateRepository", "ecr:TagResource"],
                    "Resource": "*",
                    "Condition": {"StringLike": {format!("aws:RequestTag/{PROJECT_KEY}"): "proj-*"}}
                }]
            });
            let key = tagged_session_of(&router, "project-like", policy, &[]).await;
            let rows: &[(&str, &str, u16)] = &[("proj-0001", "matching", 200), ("team-0001", "not-matching", 403)];
            for (project, name, expected) in rows {
                let (status, body) = ecr(
                    &router,
                    &key,
                    "CreateRepository",
                    &json!({"repositoryName": format!("acme-tenants/{name}"), "tags": ecr_tags(&[(PROJECT_KEY, project)])}),
                )
                .await;
                assert_eq!(status, *expected, "project tag {project}: {body}");
            }
        })
    });
}

#[test]
fn a_deny_with_a_condition_refuses_what_its_condition_holds_for() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            seeded_repository(&router, "acme-tenants/protected", &[("protected", "true")]).await;
            seeded_repository(&router, "acme-tenants/disposable", &[("protected", "false")]).await;
            let policy = json!({
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "ecr:*", "Resource": "*"},
                    {
                        "Effect": "Deny",
                        "Action": "ecr:DeleteRepository",
                        "Resource": "*",
                        "Condition": {"StringEquals": {"aws:ResourceTag/protected": "true"}}
                    }
                ]
            });
            let key = tagged_session_of(&router, "protected-deny", policy, &[]).await;

            let (protected, protected_body) =
                ecr(&router, &key, "DeleteRepository", &json!({"repositoryName": "acme-tenants/protected"})).await;
            let (disposable, disposable_body) =
                ecr(&router, &key, "DeleteRepository", &json!({"repositoryName": "acme-tenants/disposable"})).await;

            assert_eq!(protected, 403, "{protected_body}");
            assert_eq!(disposable, 200, "{disposable_body}");
        })
    });
}

#[test]
fn an_untag_is_decided_on_the_keys_it_removes() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            seeded_repository(&router, "acme-tenants/owned", &[(TENANT_KEY, "tn-a"), ("note", "x")]).await;
            let policy = json!({
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "ecr:UntagResource", "Resource": "*"},
                    {
                        "Effect": "Deny",
                        "Action": "ecr:UntagResource",
                        "Resource": "*",
                        "Condition": {"ForAnyValue:StringEquals": {"aws:TagKeys": [TENANT_KEY]}}
                    }
                ]
            });
            let key = tagged_session_of(&router, "untagger", policy, &[]).await;
            let arn = repository_arn("acme-tenants/owned");

            let (owner, owner_body) =
                ecr(&router, &key, "UntagResource", &json!({"resourceArn": arn, "tagKeys": [TENANT_KEY]})).await;
            let (note, note_body) = ecr(&router, &key, "UntagResource", &json!({"resourceArn": arn, "tagKeys": ["note"]})).await;

            assert_eq!(owner, 403, "{owner_body}");
            assert_eq!(note, 200, "{note_body}");
        })
    });
}

#[test]
fn a_condition_over_a_key_the_gate_does_not_model_fails_closed() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            let unknown = json!({"StringEquals": {"aws:SourceVpc": "vpc-0001"}});
            let conditioned_allow = json!({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "ecr:CreateRepository", "Resource": "*", "Condition": unknown}]
            });
            let conditioned_deny = json!({
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "ecr:CreateRepository", "Resource": "*"},
                    {"Effect": "Deny", "Action": "ecr:CreateRepository", "Resource": "*", "Condition": unknown}
                ]
            });
            let allow_key = tagged_session_of(&router, "unknown-allow", conditioned_allow, &[]).await;
            let deny_key = tagged_session_of(&router, "unknown-deny", conditioned_deny, &[]).await;

            let (allowed, allowed_body) =
                ecr(&router, &allow_key, "CreateRepository", &json!({"repositoryName": "acme-tenants/unknown-allow"})).await;
            let (denied, denied_body) =
                ecr(&router, &deny_key, "CreateRepository", &json!({"repositoryName": "acme-tenants/unknown-deny"})).await;

            assert_eq!(allowed, 403, "an Allow whose condition cannot be decided grants nothing: {allowed_body}");
            assert_eq!(denied, 403, "a Deny whose condition cannot be decided still refuses: {denied_body}");
        })
    });
}

/// The policy a tenant's build credential is minted under: the registry token, and push and
/// pull only in repositories of its own tenant's path that carry its own tenant tag.
fn tenant_push_policy() -> Value {
    let own_path = format!("arn:aws:ecr:{REGION}:*:repository/acme-tenants/${{aws:PrincipalTag/{TENANT_KEY}}}/*");
    json!({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": [
                    "ecr:BatchCheckLayerAvailability", "ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage",
                    "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload", "ecr:PutImage",
                    "ecr:DescribeImages"
                ],
                "Resource": own_path,
                "Condition": {
                    "StringEquals": {format!("aws:ResourceTag/{TENANT_KEY}"): format!("${{aws:PrincipalTag/{TENANT_KEY}}}")}
                }
            }
        ]
    })
}

/// One registry (`/v2/`) request with the `docker login` credential `credential`; answers the
/// status and the body.
async fn registry(router: &MultiServiceRouter, method: &str, path: &str, credential: &str, body: &[u8]) -> (u16, String) {
    let request = http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", format!("{}.dkr.ecr.{REGION}.amazonaws.com", engine::emulator_account_id()))
        .header("authorization", credential)
        .header("content-type", "application/octet-stream")
        .body(Bytes::copy_from_slice(body))
        .expect("a well-formed request");
    let response = router.dispatch(request).await;
    (response.status().as_u16(), String::from_utf8_lossy(response.body()).into_owned())
}

/// The `docker login` credential `GetAuthorizationToken` issues to the session `access_key_id`.
async fn registry_credential(router: &MultiServiceRouter, access_key_id: &str) -> String {
    let (status, body) = ecr(router, access_key_id, "GetAuthorizationToken", &json!({})).await;
    assert_eq!(status, 200, "GetAuthorizationToken: {body}");
    let token = parsed(&body)["authorizationData"][0]["authorizationToken"]
        .as_str()
        .unwrap_or_else(|| panic!("no token in {body}"))
        .to_string();
    format!("Basic {token}")
}

#[test]
fn a_tenant_build_credential_pushes_and_reads_only_in_its_own_tenant_repositories() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            seeded_repository(&router, "acme-tenants/tn-a/proj-0001/web", &[(TENANT_KEY, "tn-a"), (PROJECT_KEY, "proj-0001")]).await;
            seeded_repository(&router, "acme-tenants/tn-a/proj-0002/web", &[(TENANT_KEY, "tn-b"), (PROJECT_KEY, "proj-0002")]).await;
            seeded_repository(&router, "acme-tenants/tn-b/proj-0003/web", &[(TENANT_KEY, "tn-b"), (PROJECT_KEY, "proj-0003")]).await;
            let key = tagged_session_of(&router, "tenant-a-build", tenant_push_policy(), &[(TENANT_KEY, "tn-a")]).await;
            let credential = registry_credential(&router, &key).await;
            let layer = b"tenant-a layer";
            let digest = format!("sha256:{}", sha256_hex(layer));
            let rows: &[(&str, &str, u16)] = &[
                ("its own repository", "acme-tenants/tn-a/proj-0001/web", 201),
                ("its own path carrying another tenant's tag", "acme-tenants/tn-a/proj-0002/web", 403),
                ("another tenant's repository", "acme-tenants/tn-b/proj-0003/web", 403),
            ];
            for (case, name, expected) in rows {
                let (pushed, pushed_body) = registry(
                    &router,
                    "POST",
                    &format!("/v2/{name}/blobs/uploads/?digest={}", digest.replace(':', "%3A")),
                    &credential,
                    layer,
                )
                .await;
                assert_eq!(pushed, *expected, "case {case}: blob push: {pushed_body}");
                let (checked, checked_body) =
                    registry(&router, "HEAD", &format!("/v2/{name}/blobs/{digest}"), &credential, b"").await;
                let (described, described_body) =
                    ecr(&router, &key, "DescribeImages", &json!({"repositoryName": name})).await;
                if *expected == 403 {
                    assert!(pushed_body.contains("DENIED"), "case {case}: {pushed_body}");
                    assert_eq!(checked, 403, "case {case}: blob check: {checked_body}");
                    assert_eq!(described, 403, "case {case}: DescribeImages: {described_body}");
                } else {
                    assert_eq!(checked, 200, "case {case}: blob check: {checked_body}");
                    assert_eq!(described, 200, "case {case}: DescribeImages: {described_body}");
                }
            }
        })
    });
}

/// The lowercase hex SHA-256 of `bytes`, which a blob digest names.
fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn a_registry_credential_minted_under_a_session_policy_reaches_only_what_the_session_policy_allows() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            seeded_repository(&router, "acme-tenants/tn-a/proj-0001/web", &[(TENANT_KEY, "tn-a")]).await;
            seeded_repository(&router, "acme-tenants/tn-b/proj-0002/web", &[(TENANT_KEY, "tn-b")]).await;
            // The role reads every tenant's repositories; the session policy the minter passes
            // caps one session to tenant A's, the way a cell's registry token minter scopes it.
            let role_policy = json!({
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
                    {
                        "Effect": "Allow",
                        "Action": ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:DescribeImages"],
                        "Resource": format!("arn:aws:ecr:{REGION}:*:repository/acme-tenants/*")
                    }
                ]
            });
            let session_policy = json!({
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
                    {
                        "Effect": "Allow",
                        "Action": ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:DescribeImages"],
                        "Resource": format!("arn:aws:ecr:{REGION}:*:repository/acme-tenants/tn-a/*")
                    }
                ]
            });
            let key = scoped_session_of(&router, "cell-registry-token", role_policy, session_policy).await;
            let credential = registry_credential(&router, &key).await;
            let digest = format!("sha256:{}", sha256_hex(b"absent"));
            let rows: &[(&str, &str, u16)] = &[
                ("the repository the session policy allows", "acme-tenants/tn-a/proj-0001/web", 404),
                ("a repository only the role allows", "acme-tenants/tn-b/proj-0002/web", 403),
            ];
            for (case, name, expected) in rows {
                let (checked, checked_body) =
                    registry(&router, "HEAD", &format!("/v2/{name}/blobs/{digest}"), &credential, b"").await;
                assert_eq!(checked, *expected, "case {case}: blob check: {checked_body}");
                let (described, described_body) =
                    ecr(&router, &key, "DescribeImages", &json!({"repositoryName": name})).await;
                // The router's gate lets the call through, since the role allows it; ECR's own
                // authorization refuses it for the session policy, with the status AWS's
                // Common Errors table gives AccessDeniedException: 400.
                let signed = if *expected == 403 { 400 } else { 200 };
                assert_eq!(described, signed, "case {case}: DescribeImages: {described_body}");
                if signed == 400 {
                    assert!(described_body.contains("AccessDeniedException"), "case {case}: {described_body}");
                    // The role allows the call: the refusal names the session policy, the
                    // one thing that withheld it, as AWS does.
                    assert!(described_body.contains("session policy"), "case {case}: the refusal does not name the session policy: {described_body}");
                }
            }
        })
    });
}

/// A role `name` with the inline policy `policy`, and the access key id of a session of it
/// scoped down by the inline session policy `session_policy`.
async fn scoped_session_of(router: &MultiServiceRouter, name: &str, policy: Value, session_policy: Value) -> String {
    let trust = json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]
    });
    let created = iam(router, "CreateRole", &[("RoleName", name), ("AssumeRolePolicyDocument", &trust.to_string())]).await;
    iam(router, "PutRolePolicy", &[("RoleName", name), ("PolicyName", "inline"), ("PolicyDocument", &policy.to_string())]).await;
    let role_arn = element(&created, "Arn");
    let session_policy = session_policy.to_string();
    let params = [("RoleArn", role_arn.as_str()), ("RoleSessionName", "scoped"), ("Policy", session_policy.as_str())];
    let (status, body) =
        query(router, ADMINISTRATOR_KEY, "sts", &format!("sts.{REGION}.amazonaws.com"), "AssumeRole", "2011-06-15", &params)
            .await;
    assert_eq!(status, 200, "AssumeRole: {body}");
    element(&body, "AccessKeyId")
}

#[test]
fn an_ecr_resource_tag_and_a_role_tag_decide_like_their_aws_counterparts() {
    on_enforcing_router(|router| {
        Box::pin(async move {
            seeded_repository(&router, "acme-tenants/tn-a/proj-0001/web", &[(TENANT_KEY, "tn-a")]).await;
            seeded_repository(&router, "acme-tenants/tn-b/proj-0002/web", &[(TENANT_KEY, "tn-b")]).await;
            // The role carries the tenant as a ROLE tag and the session carries no session tag:
            // aws:PrincipalTag/ reads the role's tags. The repository tag is matched under ECR's
            // own spelling, ecr:ResourceTag/.
            let policy = json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "ecr:DescribeImages",
                    "Resource": format!("arn:aws:ecr:{REGION}:*:repository/acme-tenants/*"),
                    "Condition": {"StringEquals": {format!("ecr:ResourceTag/{TENANT_KEY}"): format!("${{aws:PrincipalTag/{TENANT_KEY}}}")}}
                }]
            });
            let key = tagged_session_of(&router, "role-tagged-reader", policy, &[]).await;
            iam(&router, "TagRole", &[("RoleName", "role-tagged-reader"), ("Tags.member.1.Key", TENANT_KEY), ("Tags.member.1.Value", "tn-a")]).await;
            for (name, expected) in [("acme-tenants/tn-a/proj-0001/web", 200), ("acme-tenants/tn-b/proj-0002/web", 403)] {
                let (status, body) = ecr(&router, &key, "DescribeImages", &json!({"repositoryName": name})).await;
                assert_eq!(status, expected, "{name}: {body}");
            }
        })
    });
}
