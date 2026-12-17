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
