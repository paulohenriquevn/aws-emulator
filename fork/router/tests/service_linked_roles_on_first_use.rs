// SPDX-License-Identifier: CC0-1.0

//! A service that links a role to itself creates that service-linked role the first time the
//! account uses it, as AWS does ("Create a service-linked role", IAM User Guide): Elastic Load
//! Balancing on a load balancer (Classic included), Amazon EC2 Auto Scaling on an Auto Scaling
//! group, Amazon EKS on a cluster and on a managed node group, Amazon RDS on a DB instance and
//! on a DB cluster, and Amazon ElastiCache on a cache cluster and on a replication group. The
//! role carries the name AWS publishes and the path `/aws-service-role/<principal>/`, and a
//! later create leaves it as it is.
//!
//! The creation is decided for the CALLER of the creating operation, as
//! `iam:CreateServiceLinkedRole` on the role with `iam:AWSServiceName` in the condition
//! context: a caller allowed the service's action but not the role's creation is refused
//! before anything is created, and a grant scoped to one service's name links that service's
//! role and no other. `CreateServiceLinkedRole` itself is decided with the same key.
//!
//! Every call goes through the assembled router over HTTP. The router runs with signature
//! checks off, so a request is signed with its access key id alone; `AKIDEXAMPLE` is the
//! emulator's own credential, which no policy limits.

use aws_emulator_fork_router::{build_services, InMemoryEngine};
use bytes::Bytes;
use serde_json::{json, Value};
use smithy_server_runtime::MultiServiceRouter;
use std::sync::Arc;
use std::time::{Duration, Instant};

const REGION: &str = "us-east-1";
const ADMINISTRATOR_KEY: &str = "AKIDEXAMPLE";
const DEADLINE: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Assembling the router needs a larger stack than a test thread has (see main.rs).
const ROUTER_STACK_SIZE: usize = 64 * 1024 * 1024;

const ELASTIC_LOAD_BALANCING: (&str, &str) = ("elasticloadbalancing.amazonaws.com", "AWSServiceRoleForElasticLoadBalancing");
const AUTO_SCALING: (&str, &str) = ("autoscaling.amazonaws.com", "AWSServiceRoleForAutoScaling");
const EKS_CLUSTER: (&str, &str) = ("eks.amazonaws.com", "AWSServiceRoleForAmazonEKS");
const EKS_NODEGROUP: (&str, &str) = ("eks-nodegroup.amazonaws.com", "AWSServiceRoleForAmazonEKSNodegroup");
const RDS: (&str, &str) = ("rds.amazonaws.com", "AWSServiceRoleForRDS");
const ELASTICACHE: (&str, &str) = ("elasticache.amazonaws.com", "AWSServiceRoleForElastiCache");

fn on_router(case: impl FnOnce(MultiServiceRouter) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>> + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(ROUTER_STACK_SIZE)
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_stack_size(ROUTER_STACK_SIZE)
                .enable_all()
                .build()
                .expect("a tokio runtime");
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

/// One REST JSON call to EKS; answers the status and the parsed body.
async fn eks(router: &MultiServiceRouter, access_key_id: &str, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    let host = format!("eks.{REGION}.amazonaws.com");
    let request = http::Request::builder()
        .method(method)
        .uri(format!("https://{host}{path}"))
        .header("host", host)
        .header("authorization", authorization(access_key_id, "eks"))
        .header("content-type", "application/json")
        .body(Bytes::from(body.map(|body| body.to_string()).unwrap_or_default()))
        .expect("a well-formed request");
    let response = router.dispatch(request).await;
    let status = response.status().as_u16();
    (status, serde_json::from_slice(response.body()).unwrap_or(Value::Null))
}

async fn iam(router: &MultiServiceRouter, access_key_id: &str, action: &str, params: &[(&str, &str)]) -> (u16, String) {
    query(router, access_key_id, "iam", "iam.amazonaws.com", action, "2010-05-08", params).await
}

async fn administrator_iam(router: &MultiServiceRouter, action: &str, params: &[(&str, &str)]) -> String {
    let (status, body) = iam(router, ADMINISTRATOR_KEY, action, params).await;
    assert_eq!(status, 200, "{action}: {body}");
    body
}

async fn ec2(router: &MultiServiceRouter, action: &str, params: &[(&str, &str)]) -> String {
    let (status, body) = query(router, ADMINISTRATOR_KEY, "ec2", &format!("ec2.{REGION}.amazonaws.com"), action, "2016-11-15", params).await;
    assert_eq!(status, 200, "{action}: {body}");
    body
}

async fn elbv2(router: &MultiServiceRouter, access_key_id: &str, action: &str, params: &[(&str, &str)]) -> (u16, String) {
    let host = format!("elasticloadbalancing.{REGION}.amazonaws.com");
    query(router, access_key_id, "elasticloadbalancing", &host, action, "2015-12-01", params).await
}

async fn classic_elb(router: &MultiServiceRouter, access_key_id: &str, action: &str, params: &[(&str, &str)]) -> (u16, String) {
    let host = format!("elasticloadbalancing.{REGION}.amazonaws.com");
    query(router, access_key_id, "elasticloadbalancing", &host, action, "2012-06-01", params).await
}

async fn autoscaling(router: &MultiServiceRouter, access_key_id: &str, action: &str, params: &[(&str, &str)]) -> (u16, String) {
    let host = format!("autoscaling.{REGION}.amazonaws.com");
    query(router, access_key_id, "autoscaling", &host, action, "2011-01-01", params).await
}

async fn rds(router: &MultiServiceRouter, access_key_id: &str, action: &str, params: &[(&str, &str)]) -> (u16, String) {
    let host = format!("rds.{REGION}.amazonaws.com");
    query(router, access_key_id, "rds", &host, action, "2014-10-31", params).await
}

async fn elasticache(router: &MultiServiceRouter, access_key_id: &str, action: &str, params: &[(&str, &str)]) -> (u16, String) {
    let host = format!("elasticache.{REGION}.amazonaws.com");
    query(router, access_key_id, "elasticache", &host, action, "2015-02-02", params).await
}

fn element(xml: &str, name: &str) -> String {
    xml.split(&format!("<{name}>"))
        .nth(1)
        .and_then(|rest| rest.split(&format!("</{name}>")).next())
        .unwrap_or_else(|| panic!("no <{name}> in {xml}"))
        .to_string()
}

/// The account holds no role named `role_name`: `GetRole` answers 404 `NoSuchEntity`.
async fn assert_absent(router: &MultiServiceRouter, (_, role_name): (&str, &str)) {
    let (status, body) = iam(router, ADMINISTRATOR_KEY, "GetRole", &[("RoleName", role_name)]).await;
    assert_eq!(status, 404, "{role_name} must not exist yet: {body}");
    assert!(body.contains("NoSuchEntity"), "{body}");
}

/// The account holds the service-linked role `role_name` of `principal`, under the path IAM
/// reserves for it and the ARN that path gives; answers its `RoleId`.
async fn assert_linked(router: &MultiServiceRouter, (principal, role_name): (&str, &str)) -> String {
    let (status, body) = iam(router, ADMINISTRATOR_KEY, "GetRole", &[("RoleName", role_name)]).await;
    assert_eq!(status, 200, "{role_name} must exist: {body}");
    let path = format!("/aws-service-role/{principal}/");
    assert_eq!(element(&body, "Path"), path, "{body}");
    assert_eq!(element(&body, "RoleName"), role_name, "{body}");
    let arn = element(&body, "Arn");
    assert!(arn.starts_with("arn:aws:iam::"), "{arn}");
    assert!(arn.ends_with(&format!(":role{path}{role_name}")), "{arn}");
    element(&body, "RoleId")
}

fn allow(actions: &[&str]) -> Value {
    json!({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]})
}

/// `actions` on every resource, and `iam:CreateServiceLinkedRole` only for the service
/// `aws_service_name`, as each service's "Using service-linked roles" page scopes it.
fn allow_with_linked_role_for(actions: &[&str], aws_service_name: &str) -> Value {
    json!({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": actions, "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": "iam:CreateServiceLinkedRole",
                "Resource": "*",
                "Condition": {"StringEquals": {"iam:AWSServiceName": aws_service_name}}
            }
        ]
    })
}

/// A role `name` with the inline policy `policy`, and the access key id of a session of it.
async fn session_of(router: &MultiServiceRouter, name: &str, policy: Value) -> String {
    let trust = json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]
    });
    let created = administrator_iam(router, "CreateRole", &[("RoleName", name), ("AssumeRolePolicyDocument", &trust.to_string())]).await;
    administrator_iam(router, "PutRolePolicy", &[("RoleName", name), ("PolicyName", "inline"), ("PolicyDocument", &policy.to_string())]).await;
    let role_arn = element(&created, "Arn");
    let (status, body) = query(
        router,
        ADMINISTRATOR_KEY,
        "sts",
        &format!("sts.{REGION}.amazonaws.com"),
        "AssumeRole",
        "2011-06-15",
        &[("RoleArn", &role_arn), ("RoleSessionName", "linked-roles")],
    )
    .await;
    assert_eq!(status, 200, "AssumeRole: {body}");
    element(&body, "AccessKeyId")
}

/// A VPC with a subnet in each of two Availability Zones; answers the two subnets.
async fn network(router: &MultiServiceRouter) -> Vec<String> {
    let vpc = element(&ec2(router, "CreateVpc", &[("CidrBlock", "10.80.0.0/16")]).await, "vpcId");
    let mut subnets = Vec::new();
    for (cidr, zone) in [("10.80.1.0/24", "us-east-1a"), ("10.80.2.0/24", "us-east-1b")] {
        let created = ec2(router, "CreateSubnet", &[("VpcId", &vpc), ("CidrBlock", cidr), ("AvailabilityZone", zone)]).await;
        subnets.push(element(&created, "subnetId"));
    }
    subnets
}

/// A role Amazon EKS may assume, as a cluster's and a node group's role is.
async fn eks_role(router: &MultiServiceRouter) -> String {
    let trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":["eks.amazonaws.com","ec2.amazonaws.com"]},"Action":"sts:AssumeRole"}]}"#;
    let created = administrator_iam(router, "CreateRole", &[("RoleName", "linked-roles-eks"), ("AssumeRolePolicyDocument", trust)]).await;
    element(&created, "Arn")
}

async fn create_eks_cluster(router: &MultiServiceRouter, access_key_id: &str, name: &str, role_arn: &str, subnets: &[String]) -> (u16, Value) {
    eks(
        router,
        access_key_id,
        "POST",
        "/clusters",
        Some(json!({"name": name, "roleArn": role_arn, "resourcesVpcConfig": {"subnetIds": subnets}})),
    )
    .await
}

async fn wait_until_active(router: &MultiServiceRouter, name: &str) {
    let started = Instant::now();
    loop {
        let (_, described) = eks(router, ADMINISTRATOR_KEY, "GET", &format!("/clusters/{name}"), None).await;
        if described["cluster"]["status"] == json!("ACTIVE") {
            return;
        }
        assert!(started.elapsed() < DEADLINE, "the cluster never became ACTIVE: {described}");
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

async fn create_db_instance(router: &MultiServiceRouter, access_key_id: &str, identifier: &str) -> (u16, String) {
    rds(
        router,
        access_key_id,
        "CreateDBInstance",
        &[
            ("DBInstanceIdentifier", identifier),
            ("DBInstanceClass", "db.t3.micro"),
            ("Engine", "postgres"),
            ("MasterUsername", "emuadmin"),
            ("MasterUserPassword", "Example-pass-1234"),
            ("AllocatedStorage", "20"),
        ],
    )
    .await
}

async fn create_cache_cluster(router: &MultiServiceRouter, access_key_id: &str, identifier: &str) -> (u16, String) {
    elasticache(
        router,
        access_key_id,
        "CreateCacheCluster",
        &[
            ("CacheClusterId", identifier),
            ("Engine", "redis"),
            ("CacheNodeType", "cache.t3.micro"),
            ("NumCacheNodes", "1"),
        ],
    )
    .await
}

async fn create_replication_group(router: &MultiServiceRouter, identifier: &str) -> (u16, String) {
    elasticache(
        router,
        ADMINISTRATOR_KEY,
        "CreateReplicationGroup",
        &[("ReplicationGroupId", identifier), ("ReplicationGroupDescription", "linked on first use")],
    )
    .await
}

#[test]
fn a_load_balancer_links_the_elastic_load_balancing_role_once() {
    on_router(|router| {
        Box::pin(async move {
            let subnets = network(&router).await;
            assert_absent(&router, ELASTIC_LOAD_BALANCING).await;

            let (status, body) = elbv2(&router, ADMINISTRATOR_KEY, "CreateLoadBalancer", &[("Name", "linked-first"), ("Type", "network"), ("Subnets.member.1", &subnets[0])]).await;
            assert_eq!(status, 200, "CreateLoadBalancer: {body}");
            let role_id = assert_linked(&router, ELASTIC_LOAD_BALANCING).await;

            let (status, body) = elbv2(&router, ADMINISTRATOR_KEY, "CreateLoadBalancer", &[("Name", "linked-second"), ("Type", "network"), ("Subnets.member.1", &subnets[1])]).await;
            assert_eq!(status, 200, "a second CreateLoadBalancer: {body}");
            assert_eq!(assert_linked(&router, ELASTIC_LOAD_BALANCING).await, role_id);
        })
    });
}

#[test]
fn a_classic_load_balancer_links_the_elastic_load_balancing_role_once() {
    on_router(|router| {
        Box::pin(async move {
            assert_absent(&router, ELASTIC_LOAD_BALANCING).await;
            let classic = |name: &'static str| {
                [
                    ("LoadBalancerName", name),
                    ("Listeners.member.1.Protocol", "TCP"),
                    ("Listeners.member.1.LoadBalancerPort", "80"),
                    ("Listeners.member.1.InstancePort", "80"),
                    ("AvailabilityZones.member.1", "us-east-1a"),
                ]
            };

            let (status, body) = classic_elb(&router, ADMINISTRATOR_KEY, "CreateLoadBalancer", &classic("classic-first")).await;
            assert_eq!(status, 200, "CreateLoadBalancer: {body}");
            let role_id = assert_linked(&router, ELASTIC_LOAD_BALANCING).await;

            let (status, body) = classic_elb(&router, ADMINISTRATOR_KEY, "CreateLoadBalancer", &classic("classic-second")).await;
            assert_eq!(status, 200, "a second CreateLoadBalancer: {body}");
            assert_eq!(assert_linked(&router, ELASTIC_LOAD_BALANCING).await, role_id);
        })
    });
}

#[test]
fn an_auto_scaling_group_links_the_auto_scaling_role_once() {
    on_router(|router| {
        Box::pin(async move {
            assert_absent(&router, AUTO_SCALING).await;
            let group = |name: &'static str| {
                [
                    ("AutoScalingGroupName", name),
                    ("LaunchTemplate.LaunchTemplateName", "linked-roles"),
                    ("MinSize", "0"),
                    ("MaxSize", "0"),
                    ("DesiredCapacity", "0"),
                    ("AvailabilityZones.member.1", "us-east-1a"),
                ]
            };

            let (status, body) = autoscaling(&router, ADMINISTRATOR_KEY, "CreateAutoScalingGroup", &group("linked-first")).await;
            assert_eq!(status, 200, "CreateAutoScalingGroup: {body}");
            let role_id = assert_linked(&router, AUTO_SCALING).await;

            let (status, body) = autoscaling(&router, ADMINISTRATOR_KEY, "CreateAutoScalingGroup", &group("linked-second")).await;
            assert_eq!(status, 200, "a second CreateAutoScalingGroup: {body}");
            assert_eq!(assert_linked(&router, AUTO_SCALING).await, role_id);
        })
    });
}

#[test]
fn an_eks_cluster_links_the_eks_role_once() {
    on_router(|router| {
        Box::pin(async move {
            let subnets = network(&router).await;
            let role_arn = eks_role(&router).await;
            assert_absent(&router, EKS_CLUSTER).await;

            let (status, body) = create_eks_cluster(&router, ADMINISTRATOR_KEY, "linked-first", &role_arn, &subnets).await;
            assert_eq!(status, 200, "CreateCluster: {body}");
            let role_id = assert_linked(&router, EKS_CLUSTER).await;

            let (status, body) = create_eks_cluster(&router, ADMINISTRATOR_KEY, "linked-second", &role_arn, &subnets).await;
            assert_eq!(status, 200, "a second CreateCluster: {body}");
            assert_eq!(assert_linked(&router, EKS_CLUSTER).await, role_id);
        })
    });
}

#[test]
fn an_eks_node_group_links_the_node_group_role_once() {
    on_router(|router| {
        Box::pin(async move {
            let subnets = network(&router).await;
            let role_arn = eks_role(&router).await;
            let (status, body) = create_eks_cluster(&router, ADMINISTRATOR_KEY, "nodes", &role_arn, &subnets).await;
            assert_eq!(status, 200, "CreateCluster: {body}");
            wait_until_active(&router, "nodes").await;
            assert_absent(&router, EKS_NODEGROUP).await;
            let nodegroup = |name: &str| {
                json!({
                    "nodegroupName": name,
                    "subnets": subnets,
                    "nodeRole": role_arn,
                    "scalingConfig": {"minSize": 1, "maxSize": 3, "desiredSize": 2}
                })
            };

            let (status, body) = eks(&router, ADMINISTRATOR_KEY, "POST", "/clusters/nodes/node-groups", Some(nodegroup("linked-first"))).await;
            assert_eq!(status, 200, "CreateNodegroup: {body}");
            let role_id = assert_linked(&router, EKS_NODEGROUP).await;

            let (status, body) = eks(&router, ADMINISTRATOR_KEY, "POST", "/clusters/nodes/node-groups", Some(nodegroup("linked-second"))).await;
            assert_eq!(status, 200, "a second CreateNodegroup: {body}");
            assert_eq!(assert_linked(&router, EKS_NODEGROUP).await, role_id);
        })
    });
}

#[test]
fn a_db_instance_links_the_rds_role_once() {
    on_router(|router| {
        Box::pin(async move {
            assert_absent(&router, RDS).await;

            let (status, body) = create_db_instance(&router, ADMINISTRATOR_KEY, "linked-first").await;
            assert_eq!(status, 200, "CreateDBInstance: {body}");
            let role_id = assert_linked(&router, RDS).await;

            let (status, body) = create_db_instance(&router, ADMINISTRATOR_KEY, "linked-second").await;
            assert_eq!(status, 200, "a second CreateDBInstance: {body}");
            assert_eq!(assert_linked(&router, RDS).await, role_id);
        })
    });
}

#[test]
fn a_db_cluster_links_the_rds_role_once() {
    on_router(|router| {
        Box::pin(async move {
            assert_absent(&router, RDS).await;
            let cluster = |identifier: &'static str| {
                [
                    ("DBClusterIdentifier", identifier),
                    ("Engine", "aurora-postgresql"),
                    ("MasterUsername", "emuadmin"),
                    ("MasterUserPassword", "Example-pass-1234"),
                ]
            };

            let (status, body) = rds(&router, ADMINISTRATOR_KEY, "CreateDBCluster", &cluster("linked-first")).await;
            assert_eq!(status, 200, "CreateDBCluster: {body}");
            let role_id = assert_linked(&router, RDS).await;

            let (status, body) = rds(&router, ADMINISTRATOR_KEY, "CreateDBCluster", &cluster("linked-second")).await;
            assert_eq!(status, 200, "a second CreateDBCluster: {body}");
            assert_eq!(assert_linked(&router, RDS).await, role_id);
        })
    });
}

#[test]
fn a_cache_cluster_links_the_elasticache_role_once() {
    on_router(|router| {
        Box::pin(async move {
            assert_absent(&router, ELASTICACHE).await;

            let (status, body) = create_cache_cluster(&router, ADMINISTRATOR_KEY, "linked-first").await;
            assert_eq!(status, 200, "CreateCacheCluster: {body}");
            let role_id = assert_linked(&router, ELASTICACHE).await;

            let (status, body) = create_cache_cluster(&router, ADMINISTRATOR_KEY, "linked-second").await;
            assert_eq!(status, 200, "a second CreateCacheCluster: {body}");
            let (status, body) = create_replication_group(&router, "linked-group").await;
            assert_eq!(status, 200, "a CreateReplicationGroup after it: {body}");
            assert_eq!(assert_linked(&router, ELASTICACHE).await, role_id);
        })
    });
}

#[test]
fn a_replication_group_links_the_elasticache_role() {
    on_router(|router| {
        Box::pin(async move {
            assert_absent(&router, ELASTICACHE).await;

            let (status, body) = create_replication_group(&router, "linked-first").await;

            assert_eq!(status, 200, "CreateReplicationGroup: {body}");
            assert_linked(&router, ELASTICACHE).await;
        })
    });
}

#[test]
fn a_caller_that_may_not_create_the_role_is_refused_before_the_resource_is_created() {
    on_router(|router| {
        Box::pin(async move {
            let key = session_of(&router, "cache-operator", allow(&["elasticache:*", "ec2:Describe*"])).await;

            let (status, body) = create_cache_cluster(&router, &key, "refused-cache").await;

            assert_eq!(status, 403, "{body}");
            assert!(body.contains("AccessDenied"), "{body}");
            assert!(body.contains("is not authorized to perform: iam:CreateServiceLinkedRole on resource: arn:aws:iam::"), "{body}");
            assert!(body.contains("role/aws-service-role/elasticache.amazonaws.com/AWSServiceRoleForElastiCache"), "{body}");
            assert_absent(&router, ELASTICACHE).await;
            let (status, body) = elasticache(&router, ADMINISTRATOR_KEY, "DescribeCacheClusters", &[("CacheClusterId", "refused-cache")]).await;
            assert_eq!(status, 404, "the refused cluster must not exist: {body}");
            assert!(body.contains("CacheClusterNotFound"), "{body}");
        })
    });
}

#[test]
fn a_caller_that_may_not_create_the_role_creates_once_the_role_exists() {
    on_router(|router| {
        Box::pin(async move {
            let key = session_of(&router, "db-operator", allow(&["rds:*", "ec2:Describe*"])).await;
            let (status, body) = create_db_instance(&router, ADMINISTRATOR_KEY, "linked-by-the-account").await;
            assert_eq!(status, 200, "CreateDBInstance: {body}");
            let role_id = assert_linked(&router, RDS).await;

            let (status, body) = create_db_instance(&router, &key, "created-by-the-operator").await;

            assert_eq!(status, 200, "the role exists, so nothing is asked of the caller: {body}");
            assert_eq!(assert_linked(&router, RDS).await, role_id);
        })
    });
}

#[test]
fn a_grant_scoped_to_eks_links_the_eks_role_and_not_the_rds_role() {
    on_router(|router| {
        Box::pin(async move {
            let subnets = network(&router).await;
            let role_arn = eks_role(&router).await;
            let policy = allow_with_linked_role_for(&["eks:*", "rds:*", "ec2:*", "iam:PassRole", "iam:GetRole"], "eks.amazonaws.com");
            let key = session_of(&router, "platform-operator", policy).await;

            let (cluster_status, cluster_body) = create_eks_cluster(&router, &key, "scoped", &role_arn, &subnets).await;
            let (instance_status, instance_body) = create_db_instance(&router, &key, "scoped").await;

            assert_eq!(cluster_status, 200, "CreateCluster: {cluster_body}");
            assert_linked(&router, EKS_CLUSTER).await;
            assert_eq!(instance_status, 403, "CreateDBInstance: {instance_body}");
            assert!(instance_body.contains("AccessDenied"), "{instance_body}");
            assert_absent(&router, RDS).await;
            let (status, body) = rds(&router, ADMINISTRATOR_KEY, "DescribeDBInstances", &[("DBInstanceIdentifier", "scoped")]).await;
            assert_eq!(status, 404, "the refused instance must not exist: {body}");
            assert!(body.contains("DBInstanceNotFound"), "{body}");
        })
    });
}

#[test]
fn create_service_linked_role_is_decided_on_the_service_it_names() {
    on_router(|router| {
        Box::pin(async move {
            let key = session_of(&router, "cache-linker", allow_with_linked_role_for(&["iam:GetRole"], "elasticache.amazonaws.com")).await;

            let (named, named_body) = iam(&router, &key, "CreateServiceLinkedRole", &[("AWSServiceName", "elasticache.amazonaws.com")]).await;
            let (other, other_body) = iam(&router, &key, "CreateServiceLinkedRole", &[("AWSServiceName", "rds.amazonaws.com")]).await;

            assert_eq!(named, 200, "the service the grant names: {named_body}");
            assert_linked(&router, ELASTICACHE).await;
            assert_eq!(other, 403, "a service the grant does not name: {other_body}");
            assert!(other_body.contains("AccessDenied"), "{other_body}");
            assert_absent(&router, RDS).await;
        })
    });
}
