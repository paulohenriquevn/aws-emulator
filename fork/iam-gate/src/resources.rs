// SPDX-License-Identifier: CC0-1.0
//! The resources a request names, as the ARNs IAM authorizes it against.
//!
//! The source of truth is the AWS Service Authorization Reference, pinned per service in
//! `service-reference/<service>.json` (`service-reference/refresh.py` rebuilds it): for each
//! action, the resource types it is authorized against, and for each resource type, its ARN
//! formats (`arn:${Partition}:eks:${Region}:${Account}:cluster/${ClusterName}`).
//!
//! An action that lists no resource type is authorized against `*`. For one that lists some,
//! every type is filled from the request through the table at the end of this file, which
//! says, per service and resource type, which request member gives each placeholder and which
//! placeholder ([`TypeRule::key`]) tells whether the request names a resource of that type at
//! all. A request member is a JSON body member, a form field of a query-protocol body
//! (`InstanceId.1` read as `InstanceId`), a URI label of an EKS route, a query-string
//! parameter, or, for S3, the bucket and key of the address. `${Partition}` is `aws`,
//! `${Region}` the Region the request was signed for and `${Account}` the caller's account,
//! unless the table names a member for them (ECR's `registryId`).
//!
//! As on AWS, a statement must allow every resource the request names. A type the request
//! does not name (its key member is absent) is skipped. When the gate cannot name a resource
//! the request does name (a type the table does not map, a placeholder such as an EKS node
//! group's `${UUID}` the request does not carry, a KMS alias the store does not hold), the
//! request is [`Resources::Unresolved`] and is decided on its action alone, as before.

use std::collections::HashMap;
use std::sync::OnceLock;

use ::service_common::iam_authorization::wildcard_match;
use ::smithy_server_runtime::VirtualHostAddressing;
use serde_json::Value;

/// What a request is decided against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resources {
    /// Every resource the request names, as an ARN, or `*` for an action authorized against
    /// no resource type. Each must be allowed.
    Named(Vec<String>),
    /// The gate cannot name every resource the request addresses, for the reason given: the
    /// request is decided on its action alone.
    Unresolved(String),
}

/// Where the gate finds the KMS key a key identifier names.
pub trait KeyDirectory {
    /// The ARN of the key `identifier` (a key id, key ARN, alias name or alias ARN) names in
    /// `region`, or `None` when the gate does not know that key.
    fn key_arn(&self, region: &str, identifier: &str) -> Option<String>;
}

/// The partition every ARN the gate builds is in.
const PARTITION: &str = "aws";

/// The pinned Service Authorization Reference, by service prefix.
const PINNED: [(&str, &str); 8] = [
    ("ec2", include_str!("../service-reference/ec2.json")),
    ("ecr", include_str!("../service-reference/ecr.json")),
    ("eks", include_str!("../service-reference/eks.json")),
    ("elasticache", include_str!("../service-reference/elasticache.json")),
    ("kms", include_str!("../service-reference/kms.json")),
    ("logs", include_str!("../service-reference/logs.json")),
    ("rds", include_str!("../service-reference/rds.json")),
    ("s3", include_str!("../service-reference/s3.json")),
];

/// One service's pinned reference: the resource types of each action and the ARN formats of
/// each resource type.
#[derive(Debug)]
struct ServiceReference {
    actions: HashMap<String, Vec<String>>,
    resources: HashMap<String, Vec<String>>,
}

impl ServiceReference {
    /// The pinned `text` of service `prefix`. The text is part of this crate, so a document
    /// that does not have the shape `refresh.py` writes is a build defect, and this panics.
    fn parse(prefix: &str, text: &str) -> Self {
        let document: Value = serde_json::from_str(text)
            .unwrap_or_else(|error| panic!("the pinned service reference of {prefix} is not JSON: {error}"));
        let section = |name: &str| -> HashMap<String, Vec<String>> {
            let entries = document
                .get(name)
                .and_then(Value::as_object)
                .unwrap_or_else(|| panic!("the pinned service reference of {prefix} has no {name} object"));
            entries
                .iter()
                .map(|(entry, values)| {
                    let values: Vec<String> = values
                        .as_array()
                        .unwrap_or_else(|| panic!("{prefix} {name} {entry} is not a list"))
                        .iter()
                        .map(|value| {
                            value
                                .as_str()
                                .unwrap_or_else(|| panic!("{prefix} {name} {entry} lists a value that is not a string"))
                                .to_string()
                        })
                        .collect();
                    (entry.clone(), values)
                })
                .collect()
        };
        Self { actions: section("actions"), resources: section("resources") }
    }

    /// The ARN formats of `resource_type`, none when the reference does not define it.
    fn formats(&self, resource_type: &str) -> &[String] {
        self.resources.get(resource_type).map(Vec::as_slice).unwrap_or(&[])
    }
}

/// The pinned reference of service `prefix`, read once.
fn reference(prefix: &str) -> Option<&'static ServiceReference> {
    static LOADED: OnceLock<HashMap<&'static str, ServiceReference>> = OnceLock::new();
    LOADED
        .get_or_init(|| PINNED.iter().map(|(service, text)| (*service, ServiceReference::parse(service, text))).collect())
        .get(prefix)
}

/// How the request names a resource of one type.
#[derive(Debug)]
struct TypeRule {
    resource_type: &'static str,
    /// The placeholder whose value says the request names a resource of this type: absent,
    /// the request names none, and the type is skipped.
    key: &'static str,
    /// Each placeholder of the type's ARN formats (beside `Partition`, `Region` and `Account`,
    /// which have defaults) and the request members that give its value, the first present
    /// one winning. An empty list is a placeholder no request this emulator serves carries.
    placeholders: &'static [(&'static str, &'static [&'static str])],
}

/// One service's table.
#[derive(Debug)]
struct ServiceRules {
    prefix: &'static str,
    /// Members whose value is the whole ARN of the resource the request names (the tagging
    /// calls), taken as it is when it has the ARN format of one of the action's types.
    arn_members: &'static [&'static str],
    types: &'static [TypeRule],
}

/// The values of each member of a request, by member name.
type Members = HashMap<String, Vec<String>>;

/// The request, read for its resources.
struct Request<'a> {
    prefix: &'a str,
    action: &'a str,
    region: &'a str,
    account: &'a str,
    members: Members,
}

impl Request<'_> {
    /// The values of the first of `members` the request carries.
    fn values(&self, members: &[&str]) -> Option<&[String]> {
        members
            .iter()
            .find_map(|member| self.members.get(*member).filter(|values| !values.is_empty()))
            .map(Vec::as_slice)
    }

    /// The values `rule` reads for `placeholder`, normalized, or `None` when the request
    /// carries none.
    fn placeholder(&self, rule: &TypeRule, placeholder: &str) -> Option<Vec<String>> {
        let (_, members) = rule.placeholders.iter().find(|(name, _)| *name == placeholder)?;
        let values = self.values(members)?;
        Some(values.iter().map(|value| normalized(self.prefix, placeholder, value)).collect())
    }

    fn single(&self, rule: &TypeRule, placeholder: &str) -> Option<String> {
        self.placeholder(rule, placeholder).and_then(|values| values.into_iter().next())
    }
}

/// The resources the request for `action` (`<prefix>:<Action>`, as [`crate::action_of`]
/// names it) addresses; `operation` is the operation the router routed it to, `region` the
/// Region it was signed for and `account` the caller's account.
pub fn resolve(
    action: &str,
    operation: &str,
    parts: &http::request::Parts,
    body: &[u8],
    region: &str,
    account: &str,
    keys: &dyn KeyDirectory,
) -> Resources {
    let Some((prefix, name)) = action.split_once(':') else {
        return Resources::Unresolved(format!("{action} names no service prefix"));
    };
    let (Some(reference), Some(rules)) = (reference(prefix), SERVICES.iter().find(|rules| rules.prefix == prefix)) else {
        return Resources::Unresolved(format!("the gate carries no resource table for {prefix}"));
    };
    let Some(types) = reference.actions.get(name) else {
        return Resources::Unresolved(format!("the Service Authorization Reference lists no action {action}"));
    };
    if types.is_empty() {
        return Resources::Named(vec!["*".to_string()]);
    }
    let request = Request { prefix, action: name, region, account, members: members_of(prefix, operation, parts, body) };
    resolve_types(&request, rules, reference, types, keys)
}

/// What one resource type of an action comes to for a request.
enum Named {
    /// The request names no resource of this type.
    Not,
    Arns(Vec<String>),
    /// The request names one the gate cannot build the ARN of, for the reason given.
    Unknown(String),
}

fn resolve_types(
    request: &Request<'_>,
    rules: &ServiceRules,
    reference: &ServiceReference,
    types: &[String],
    keys: &dyn KeyDirectory,
) -> Resources {
    for member in rules.arn_members {
        if let Some(arn) = request.values(&[*member]).and_then(|values| values.first()) {
            let of_a_type = types.iter().any(|resource_type| has_format_of(reference.formats(resource_type), arn));
            return if of_a_type {
                Resources::Named(vec![arn.clone()])
            } else {
                Resources::Unresolved(format!("{member} {arn} is not the ARN of a resource {}:{} acts on", request.prefix, request.action))
            };
        }
    }
    let mut arns = Vec::new();
    for resource_type in types {
        let Some(rule) = rules.types.iter().find(|rule| rule.resource_type == resource_type.as_str()) else {
            return Resources::Unresolved(format!("resource type {resource_type} is not mapped to the request"));
        };
        let named = if request.prefix == "kms" && rule.resource_type == "key" {
            kms_keys(request, keys)
        } else {
            fill(request, rule, reference.formats(resource_type))
        };
        match named {
            Named::Not => {}
            Named::Arns(found) => arns.extend(found),
            Named::Unknown(reason) => return Resources::Unresolved(format!("{resource_type}: {reason}")),
        }
    }
    if arns.is_empty() {
        Resources::Unresolved(format!("the request names none of {}", types.join(", ")))
    } else {
        Resources::Named(arns)
    }
}

/// The ARNs of the resources of `rule`'s type the request names, from the type's first ARN
/// format. A key value that is already an ARN is taken as it is when it has one of the type's
/// formats.
fn fill(request: &Request<'_>, rule: &TypeRule, formats: &[String]) -> Named {
    let Some(keys) = request.placeholder(rule, rule.key) else {
        return Named::Not;
    };
    let Some(arn_format) = formats.first() else {
        return Named::Unknown(format!("the reference gives {} no ARN format", rule.resource_type));
    };
    let mut arns = Vec::with_capacity(keys.len());
    for key in keys {
        if key.starts_with("arn:") {
            if !has_format_of(formats, &key) {
                return Named::Unknown(format!("{key} is not the ARN of a {}", rule.resource_type));
            }
            arns.push(key);
            continue;
        }
        let filled = fill_format(arn_format, |name| match name {
            "Partition" => Some(PARTITION.to_string()),
            "Region" => Some(request.single(rule, name).unwrap_or_else(|| request.region.to_string())),
            "Account" => Some(request.single(rule, name).unwrap_or_else(|| request.account.to_string())),
            _ if name == rule.key => Some(key.clone()),
            _ => request.single(rule, name),
        });
        match filled {
            Ok(arn) => arns.push(arn),
            Err(reason) => return Named::Unknown(reason),
        }
    }
    Named::Arns(arns)
}

/// `arn_format` with each `${Placeholder}` replaced by its value, or the reason it cannot be.
fn fill_format(arn_format: &str, mut value_of: impl FnMut(&str) -> Option<String>) -> Result<String, String> {
    let mut arn = String::with_capacity(arn_format.len());
    let mut rest = arn_format;
    while let Some(start) = rest.find("${") {
        arn.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            return Err(format!("{arn_format} has an unterminated placeholder"));
        };
        let name = &after[..end];
        let value = value_of(name).ok_or_else(|| format!("the request carries no value for ${{{name}}}"))?;
        arn.push_str(&value);
        rest = &after[end + 1..];
    }
    arn.push_str(rest);
    Ok(arn)
}

/// Whether `arn` has one of `formats`, every placeholder standing for any text.
fn has_format_of(formats: &[String], arn: &str) -> bool {
    formats.iter().any(|arn_format| {
        fill_format(arn_format, |_| Some("*".to_string())).is_ok_and(|pattern| wildcard_match(&pattern, arn, true))
    })
}

/// A member's value as the ARN format reads it.
fn normalized(prefix: &str, placeholder: &str, value: &str) -> String {
    match (prefix, placeholder) {
        // `logGroupIdentifier` takes a name or an ARN; the format wants the name.
        ("logs", "LogGroupName") => log_group_name(value).to_string(),
        // `AliasName` is `alias/<name>`; the format is `alias/${Alias}`.
        ("kms", "Alias") => value.strip_prefix("alias/").unwrap_or(value).to_string(),
        _ => value.to_string(),
    }
}

fn log_group_name(identifier: &str) -> &str {
    let name = match identifier.split_once(":log-group:") {
        Some((head, name)) if head.starts_with("arn:") => name,
        _ => identifier,
    };
    name.strip_suffix(":*").unwrap_or(name)
}

/// The KMS keys the request names, by the key's ARN, which is what AWS authorizes a KMS call
/// against whether the request names the key by id, ARN, alias name or alias ARN: `KeyId`,
/// `TargetKeyId`, and the key an alias points at for `DeleteAlias` and `UpdateAlias`. An
/// alias the store does not hold leaves the key unknown.
fn kms_keys(request: &Request<'_>, keys: &dyn KeyDirectory) -> Named {
    let mut identifiers: Vec<&String> = Vec::new();
    for member in ["KeyId", "TargetKeyId"] {
        if let Some(values) = request.values(&[member]) {
            identifiers.extend(values);
        }
    }
    if matches!(request.action, "DeleteAlias" | "UpdateAlias") {
        if let Some(values) = request.values(&["AliasName"]) {
            identifiers.extend(values);
        }
    }
    if identifiers.is_empty() {
        return Named::Not;
    }
    let mut arns = Vec::with_capacity(identifiers.len());
    for identifier in identifiers {
        if let Some(arn) = keys.key_arn(request.region, identifier) {
            arns.push(arn);
        } else if names_an_alias(identifier) {
            return Named::Unknown(format!("the alias {identifier} names no key the gate knows"));
        } else if identifier.starts_with("arn:") {
            arns.push(identifier.clone());
        } else {
            arns.push(format!("arn:{PARTITION}:kms:{}:{}:key/{identifier}", request.region, request.account));
        }
    }
    Named::Arns(arns)
}

fn names_an_alias(identifier: &str) -> bool {
    identifier.starts_with("alias/") || (identifier.starts_with("arn:") && identifier.contains(":alias/"))
}

/// The members of a request, read the way its service's protocol carries them.
fn members_of(prefix: &str, operation: &str, parts: &http::request::Parts, body: &[u8]) -> Members {
    let mut members = Members::new();
    match prefix {
        "ec2" | "rds" | "elasticache" => {
            form_members(&mut members, body);
            if let Some(query) = parts.uri.query() {
                form_members(&mut members, query.as_bytes());
            }
        }
        "s3" => s3_members(&mut members, parts),
        "eks" => {
            json_members(&mut members, body);
            if let Some(query) = parts.uri.query() {
                form_members(&mut members, query.as_bytes());
            }
            label_members(&mut members, operation, parts.uri.path());
        }
        _ => json_members(&mut members, body),
    }
    members
}

/// The top-level string members (and lists of strings) of a JSON body.
fn json_members(members: &mut Members, body: &[u8]) {
    let Ok(Value::Object(object)) = serde_json::from_slice::<Value>(body) else {
        return;
    };
    for (name, value) in object {
        let values: Vec<String> = match value {
            Value::String(text) => vec![text],
            Value::Array(items) => items
                .into_iter()
                .filter_map(|item| match item {
                    Value::String(text) => Some(text),
                    _ => None,
                })
                .collect(),
            _ => continue,
        };
        members.entry(name).or_default().extend(values);
    }
}

/// The fields of a form-encoded body or query string, by member name: `Name`, and a list
/// member's `Name.N` (EC2) or `Name.member.N` / `Name.Item.N` (query). Fields of nested
/// structures (`Filter.1.Name`) are left out.
fn form_members(members: &mut Members, form: &[u8]) {
    let text = String::from_utf8_lossy(form);
    for pair in text.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let key = percent_decoded(key, true);
        if let Some(name) = form_member_name(&key) {
            members.entry(name.to_string()).or_default().push(percent_decoded(value, true));
        }
    }
}

fn form_member_name(key: &str) -> Option<&str> {
    let is_index = |field: &str| !field.is_empty() && field.bytes().all(|byte| byte.is_ascii_digit());
    let fields: Vec<&str> = key.split('.').collect();
    match fields.as_slice() {
        [name] => Some(*name),
        [name, index] if is_index(*index) => Some(*name),
        [name, _, index] if is_index(*index) => Some(*name),
        _ => None,
    }
}

/// The URI labels of an EKS route, by label name.
fn label_members(members: &mut Members, operation: &str, path: &str) {
    let Some(&(_, route)) = EKS_ROUTES.iter().find(|route| route.0 == operation) else {
        return;
    };
    let route_fields: Vec<&str> = route.trim_start_matches('/').split('/').collect();
    let path_fields: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if route_fields.len() != path_fields.len() {
        return;
    }
    let mut labels = Vec::new();
    for (expected, given) in route_fields.iter().zip(path_fields.iter()) {
        match expected.strip_prefix('{').and_then(|label| label.strip_suffix('}')) {
            Some(label) => labels.push((label, percent_decoded(given, false))),
            None if expected == given => {}
            None => return,
        }
    }
    for (label, value) in labels {
        members.entry(label.to_string()).or_default().push(value);
    }
}

/// The hosts that name an S3 bucket in their first labels, from the S3 model's endpoint
/// rules, as the router reads them (`smithy_server_runtime::virtual_host`).
const S3_VIRTUAL_HOSTS: VirtualHostAddressing = VirtualHostAddressing::new(&[
    "s3-accelerate.dualstack.{dnsSuffix}",
    "s3-accelerate.{dnsSuffix}",
    "s3-fips.dualstack.{region}.{dnsSuffix}",
    "s3-fips.{region}.{dnsSuffix}",
    "s3.dualstack.{region}.{dnsSuffix}",
    "s3.{dnsSuffix}",
    "s3.{region}.{dnsSuffix}",
]);

/// The bucket (`Bucket`) and object key (`Key`) an S3 request addresses: from the host and the
/// path for a virtual-hosted address, from the path alone for a path-style one.
fn s3_members(members: &mut Members, parts: &http::request::Parts) {
    let host = parts
        .headers
        .get(http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .or_else(|| parts.uri.authority().map(|authority| authority.as_str()));
    let path = parts.uri.path();
    let rest = path.strip_prefix('/').unwrap_or(path);
    let (bucket, key) = match host.and_then(|host| S3_VIRTUAL_HOSTS.split(host)) {
        Some(virtual_host) => (virtual_host.bucket.to_string(), rest.to_string()),
        None => match rest.split_once('/') {
            Some((bucket, key)) => (bucket.to_string(), key.to_string()),
            None => (rest.to_string(), String::new()),
        },
    };
    let (bucket, key) = (percent_decoded(&bucket, false), percent_decoded(&key, false));
    if !bucket.is_empty() {
        members.insert("Bucket".to_string(), vec![bucket]);
    }
    if !key.is_empty() {
        members.insert("Key".to_string(), vec![key]);
    }
}

/// `text` with its `%XX` escapes decoded (and `+` read as a space in a form).
fn percent_decoded(text: &str, plus_is_space: bool) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let escaped = (bytes[at] == b'%')
            .then(|| bytes.get(at + 1..at + 3))
            .flatten()
            .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match escaped {
            Some(byte) => {
                decoded.push(byte);
                at += 3;
            }
            None => {
                decoded.push(if plus_is_space && bytes[at] == b'+' { b' ' } else { bytes[at] });
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

// The table. Each row was read against the operation input shapes of the service's Smithy
// model (`services/<crate>/smithy-model/`): a member listed here is the member that names a
// resource of that type wherever an action of the type carries it. A type an action lists
// and this table does not map leaves that action unresolved, so it is decided on the action.

const EC2_TYPES: &[TypeRule] = &[
    TypeRule { resource_type: "instance", key: "InstanceId", placeholders: &[("InstanceId", &["InstanceId"])] },
    TypeRule { resource_type: "security-group", key: "SecurityGroupId", placeholders: &[("SecurityGroupId", &["GroupId", "SecurityGroupId"])] },
    TypeRule { resource_type: "security-group-rule", key: "SecurityGroupRuleId", placeholders: &[("SecurityGroupRuleId", &["SecurityGroupRuleId"])] },
    TypeRule { resource_type: "vpc", key: "VpcId", placeholders: &[("VpcId", &["VpcId"])] },
    TypeRule { resource_type: "subnet", key: "SubnetId", placeholders: &[("SubnetId", &["SubnetId"])] },
    TypeRule { resource_type: "volume", key: "VolumeId", placeholders: &[("VolumeId", &["VolumeId"])] },
    TypeRule { resource_type: "snapshot", key: "SnapshotId", placeholders: &[("SnapshotId", &["SnapshotId"])] },
    TypeRule { resource_type: "image", key: "ImageId", placeholders: &[("ImageId", &["ImageId"])] },
    TypeRule { resource_type: "network-interface", key: "NetworkInterfaceId", placeholders: &[("NetworkInterfaceId", &["NetworkInterfaceId"])] },
    TypeRule { resource_type: "internet-gateway", key: "InternetGatewayId", placeholders: &[("InternetGatewayId", &["InternetGatewayId"])] },
    TypeRule { resource_type: "route-table", key: "RouteTableId", placeholders: &[("RouteTableId", &["RouteTableId"])] },
    TypeRule { resource_type: "natgateway", key: "NatGatewayId", placeholders: &[("NatGatewayId", &["NatGatewayId"])] },
    TypeRule { resource_type: "elastic-ip", key: "AllocationId", placeholders: &[("AllocationId", &["AllocationId"])] },
    TypeRule { resource_type: "key-pair", key: "KeyPairName", placeholders: &[("KeyPairName", &["KeyName"])] },
    TypeRule { resource_type: "launch-template", key: "LaunchTemplateId", placeholders: &[("LaunchTemplateId", &["LaunchTemplateId"])] },
    TypeRule { resource_type: "network-acl", key: "NaclId", placeholders: &[("NaclId", &["NetworkAclId"])] },
    TypeRule { resource_type: "vpc-endpoint", key: "VpcEndpointId", placeholders: &[("VpcEndpointId", &["VpcEndpointId"])] },
    TypeRule { resource_type: "dhcp-options", key: "DhcpOptionsId", placeholders: &[("DhcpOptionsId", &["DhcpOptionsId"])] },
];

const ECR_TYPES: &[TypeRule] = &[
    TypeRule { resource_type: "repository", key: "RepositoryName", placeholders: &[("RepositoryName", &["repositoryName"]), ("Account", &["registryId"])] },
];

// A node group, add-on, Fargate profile and capability ARN ends in a `${UUID}` no request
// carries, so a request naming one stays unresolved; they are listed so that a request that
// names none of them (`DescribeUpdate` of the cluster itself) is resolved on its cluster.
const EKS_TYPES: &[TypeRule] = &[
    TypeRule { resource_type: "cluster", key: "ClusterName", placeholders: &[("ClusterName", &["clusterName", "name"])] },
    TypeRule { resource_type: "nodegroup", key: "NodegroupName", placeholders: &[("ClusterName", &["clusterName", "name"]), ("NodegroupName", &["nodegroupName"]), ("UUID", &[])] },
    TypeRule { resource_type: "addon", key: "AddonName", placeholders: &[("ClusterName", &["clusterName", "name"]), ("AddonName", &["addonName"]), ("UUID", &[])] },
    TypeRule { resource_type: "fargateprofile", key: "FargateProfileName", placeholders: &[("ClusterName", &["clusterName"]), ("FargateProfileName", &["fargateProfileName"]), ("UUID", &[])] },
    TypeRule { resource_type: "capability", key: "CapabilityName", placeholders: &[("ClusterName", &["clusterName", "name"]), ("CapabilityName", &["capabilityName"]), ("CapabilityType", &[]), ("UUID", &[])] },
    TypeRule { resource_type: "podidentityassociation", key: "UUID", placeholders: &[("ClusterName", &["clusterName"]), ("UUID", &["associationId"])] },
];

const ELASTICACHE_TYPES: &[TypeRule] = &[
    TypeRule { resource_type: "cluster", key: "CacheClusterId", placeholders: &[("CacheClusterId", &["CacheClusterId"])] },
    TypeRule { resource_type: "replicationgroup", key: "ReplicationGroupId", placeholders: &[("ReplicationGroupId", &["ReplicationGroupId"])] },
    TypeRule { resource_type: "parametergroup", key: "CacheParameterGroupName", placeholders: &[("CacheParameterGroupName", &["CacheParameterGroupName"])] },
    TypeRule { resource_type: "subnetgroup", key: "CacheSubnetGroupName", placeholders: &[("CacheSubnetGroupName", &["CacheSubnetGroupName"])] },
    TypeRule { resource_type: "securitygroup", key: "CacheSecurityGroupName", placeholders: &[("CacheSecurityGroupName", &["CacheSecurityGroupName", "CacheSecurityGroupNames"])] },
    TypeRule { resource_type: "snapshot", key: "SnapshotName", placeholders: &[("SnapshotName", &["SnapshotName"])] },
    TypeRule { resource_type: "serverlesscache", key: "ServerlessCacheName", placeholders: &[("ServerlessCacheName", &["ServerlessCacheName"])] },
    TypeRule { resource_type: "serverlesscachesnapshot", key: "ServerlessCacheSnapshotName", placeholders: &[("ServerlessCacheSnapshotName", &["ServerlessCacheSnapshotName"])] },
    TypeRule { resource_type: "user", key: "UserId", placeholders: &[("UserId", &["UserId"])] },
    TypeRule { resource_type: "usergroup", key: "UserGroupId", placeholders: &[("UserGroupId", &["UserGroupId"])] },
    TypeRule { resource_type: "globalreplicationgroup", key: "GlobalReplicationGroupId", placeholders: &[("GlobalReplicationGroupId", &["GlobalReplicationGroupId"])] },
    TypeRule { resource_type: "reserved-instance", key: "ReservedCacheNodeId", placeholders: &[("ReservedCacheNodeId", &["ReservedCacheNodeId"])] },
];

// The key type is resolved by `kms_keys` (an alias is read through the KMS store); its row
// says which members name a key.
const KMS_TYPES: &[TypeRule] = &[
    TypeRule { resource_type: "key", key: "KeyId", placeholders: &[("KeyId", &["KeyId", "TargetKeyId"])] },
    TypeRule { resource_type: "alias", key: "Alias", placeholders: &[("Alias", &["AliasName"])] },
];

const LOGS_TYPES: &[TypeRule] = &[
    TypeRule {
        resource_type: "log-group",
        key: "LogGroupName",
        placeholders: &[("LogGroupName", &["logGroupName", "logGroupIdentifier", "logGroupNames", "logGroupIdentifiers"])],
    },
    TypeRule { resource_type: "log-stream", key: "LogStreamName", placeholders: &[("LogGroupName", &["logGroupName", "logGroupIdentifier"]), ("LogStreamName", &["logStreamName"])] },
    TypeRule { resource_type: "destination", key: "DestinationName", placeholders: &[("DestinationName", &["destinationName"])] },
];

const RDS_TYPES: &[TypeRule] = &[
    TypeRule { resource_type: "db", key: "DbInstanceName", placeholders: &[("DbInstanceName", &["DBInstanceIdentifier"])] },
    TypeRule { resource_type: "cluster", key: "DbClusterInstanceName", placeholders: &[("DbClusterInstanceName", &["DBClusterIdentifier"])] },
    TypeRule { resource_type: "og", key: "OptionGroupName", placeholders: &[("OptionGroupName", &["OptionGroupName"])] },
    TypeRule { resource_type: "pg", key: "ParameterGroupName", placeholders: &[("ParameterGroupName", &["DBParameterGroupName"])] },
    TypeRule { resource_type: "cluster-pg", key: "ClusterParameterGroupName", placeholders: &[("ClusterParameterGroupName", &["DBClusterParameterGroupName"])] },
    TypeRule { resource_type: "secgrp", key: "SecurityGroupName", placeholders: &[("SecurityGroupName", &["DBSecurityGroupName", "DBSecurityGroups"])] },
    TypeRule { resource_type: "subgrp", key: "SubnetGroupName", placeholders: &[("SubnetGroupName", &["DBSubnetGroupName"])] },
    TypeRule { resource_type: "snapshot", key: "SnapshotName", placeholders: &[("SnapshotName", &["DBSnapshotIdentifier"])] },
    TypeRule { resource_type: "cluster-snapshot", key: "ClusterSnapshotName", placeholders: &[("ClusterSnapshotName", &["DBClusterSnapshotIdentifier"])] },
    TypeRule { resource_type: "cluster-endpoint", key: "DbClusterEndpoint", placeholders: &[("DbClusterEndpoint", &["DBClusterEndpointIdentifier"])] },
    TypeRule { resource_type: "es", key: "SubscriptionName", placeholders: &[("SubscriptionName", &["SubscriptionName"])] },
    TypeRule { resource_type: "global-cluster", key: "GlobalCluster", placeholders: &[("GlobalCluster", &["GlobalClusterIdentifier"])] },
    TypeRule { resource_type: "deployment", key: "BlueGreenDeploymentIdentifier", placeholders: &[("BlueGreenDeploymentIdentifier", &["BlueGreenDeploymentIdentifier"])] },
    TypeRule {
        resource_type: "db-capacity-reservation",
        key: "DBCapacityReservationIdentifier",
        placeholders: &[("DBCapacityReservationIdentifier", &["DBCapacityReservationIdentifier"])],
    },
];

// Access points are not addresses this emulator serves, so no request names one.
const S3_TYPES: &[TypeRule] = &[
    TypeRule { resource_type: "bucket", key: "BucketName", placeholders: &[("BucketName", &["Bucket"])] },
    TypeRule { resource_type: "object", key: "ObjectName", placeholders: &[("BucketName", &["Bucket"]), ("ObjectName", &["Key"])] },
    TypeRule { resource_type: "accesspoint", key: "AccessPointName", placeholders: &[("AccessPointName", &[])] },
    TypeRule { resource_type: "accesspointobject", key: "AccessPointName", placeholders: &[("AccessPointName", &[]), ("ObjectName", &["Key"])] },
];

const SERVICES: &[ServiceRules] = &[
    ServiceRules { prefix: "ec2", arn_members: &[], types: EC2_TYPES },
    ServiceRules { prefix: "ecr", arn_members: &["resourceArn"], types: ECR_TYPES },
    ServiceRules { prefix: "eks", arn_members: &["resourceArn"], types: EKS_TYPES },
    ServiceRules { prefix: "elasticache", arn_members: &["ResourceName"], types: ELASTICACHE_TYPES },
    ServiceRules { prefix: "kms", arn_members: &[], types: KMS_TYPES },
    ServiceRules { prefix: "logs", arn_members: &["resourceArn"], types: LOGS_TYPES },
    ServiceRules { prefix: "rds", arn_members: &["ResourceName", "ResourceIdentifier"], types: RDS_TYPES },
    ServiceRules { prefix: "s3", arn_members: &[], types: S3_TYPES },
];

/// The URI of each EKS operation whose action is authorized against a resource type, from the
/// EKS model's `@http` traits; its `{labels}` are request members.
const EKS_ROUTES: &[(&str, &str)] = &[
    ("ActivateCertificateAuthority", "/clusters/{clusterName}/certificate-authorities/{certificateAuthorityId}/activate"),
    ("AssociateAccessPolicy", "/clusters/{clusterName}/access-entries/{principalArn}/access-policies"),
    ("AssociateEncryptionConfig", "/clusters/{clusterName}/encryption-config/associate"),
    ("AssociateIdentityProviderConfig", "/clusters/{clusterName}/identity-provider-configs/associate"),
    ("CancelUpdate", "/clusters/{name}/updates/{updateId}/cancel-update"),
    ("CreateAccessEntry", "/clusters/{clusterName}/access-entries"),
    ("CreateAddon", "/clusters/{clusterName}/addons"),
    ("CreateCapability", "/clusters/{clusterName}/capabilities"),
    ("CreateCertificateAuthority", "/clusters/{clusterName}/certificate-authorities"),
    ("CreateFargateProfile", "/clusters/{clusterName}/fargate-profiles"),
    ("CreateNodegroup", "/clusters/{clusterName}/node-groups"),
    ("CreatePodIdentityAssociation", "/clusters/{clusterName}/pod-identity-associations"),
    ("DeleteAccessEntry", "/clusters/{clusterName}/access-entries/{principalArn}"),
    ("DeleteAddon", "/clusters/{clusterName}/addons/{addonName}"),
    ("DeleteCapability", "/clusters/{clusterName}/capabilities/{capabilityName}"),
    ("DeleteCertificateAuthority", "/clusters/{clusterName}/certificate-authorities/{certificateAuthorityId}"),
    ("DeleteCluster", "/clusters/{name}"),
    ("DeleteEksAnywhereSubscription", "/eks-anywhere-subscriptions/{id}"),
    ("DeleteFargateProfile", "/clusters/{clusterName}/fargate-profiles/{fargateProfileName}"),
    ("DeleteNodegroup", "/clusters/{clusterName}/node-groups/{nodegroupName}"),
    ("DeletePodIdentityAssociation", "/clusters/{clusterName}/pod-identity-associations/{associationId}"),
    ("DeregisterCluster", "/cluster-registrations/{name}"),
    ("DescribeAccessEntry", "/clusters/{clusterName}/access-entries/{principalArn}"),
    ("DescribeAddon", "/clusters/{clusterName}/addons/{addonName}"),
    ("DescribeCapability", "/clusters/{clusterName}/capabilities/{capabilityName}"),
    ("DescribeCertificateAuthority", "/clusters/{clusterName}/certificate-authorities/{certificateAuthorityId}"),
    ("DescribeCluster", "/clusters/{name}"),
    ("DescribeEksAnywhereSubscription", "/eks-anywhere-subscriptions/{id}"),
    ("DescribeFargateProfile", "/clusters/{clusterName}/fargate-profiles/{fargateProfileName}"),
    ("DescribeIdentityProviderConfig", "/clusters/{clusterName}/identity-provider-configs/describe"),
    ("DescribeInsight", "/clusters/{clusterName}/insights/{id}"),
    ("DescribeInsightsRefresh", "/clusters/{clusterName}/insights-refresh"),
    ("DescribeNodegroup", "/clusters/{clusterName}/node-groups/{nodegroupName}"),
    ("DescribePodIdentityAssociation", "/clusters/{clusterName}/pod-identity-associations/{associationId}"),
    ("DescribeUpdate", "/clusters/{name}/updates/{updateId}"),
    ("DisassociateAccessPolicy", "/clusters/{clusterName}/access-entries/{principalArn}/access-policies/{policyArn}"),
    ("DisassociateIdentityProviderConfig", "/clusters/{clusterName}/identity-provider-configs/disassociate"),
    ("ListAccessEntries", "/clusters/{clusterName}/access-entries"),
    ("ListAddons", "/clusters/{clusterName}/addons"),
    ("ListAssociatedAccessPolicies", "/clusters/{clusterName}/access-entries/{principalArn}/access-policies"),
    ("ListCapabilities", "/clusters/{clusterName}/capabilities"),
    ("ListCertificateAuthorities", "/clusters/{clusterName}/certificate-authorities"),
    ("ListFargateProfiles", "/clusters/{clusterName}/fargate-profiles"),
    ("ListIdentityProviderConfigs", "/clusters/{clusterName}/identity-provider-configs"),
    ("ListInsights", "/clusters/{clusterName}/insights"),
    ("ListNodegroups", "/clusters/{clusterName}/node-groups"),
    ("ListPodIdentityAssociations", "/clusters/{clusterName}/pod-identity-associations"),
    ("ListTagsForResource", "/tags/{resourceArn}"),
    ("ListUpdates", "/clusters/{name}/updates"),
    ("StartInsightsRefresh", "/clusters/{clusterName}/insights-refresh"),
    ("TagResource", "/tags/{resourceArn}"),
    ("UntagResource", "/tags/{resourceArn}"),
    ("UpdateAccessEntry", "/clusters/{clusterName}/access-entries/{principalArn}"),
    ("UpdateAddon", "/clusters/{clusterName}/addons/{addonName}/update"),
    ("UpdateCapability", "/clusters/{clusterName}/capabilities/{capabilityName}"),
    ("UpdateClusterConfig", "/clusters/{name}/update-config"),
    ("UpdateClusterVersion", "/clusters/{name}/updates"),
    ("UpdateEksAnywhereSubscription", "/eks-anywhere-subscriptions/{id}"),
    ("UpdateNodegroupConfig", "/clusters/{clusterName}/node-groups/{nodegroupName}/update-config"),
    ("UpdateNodegroupVersion", "/clusters/{clusterName}/node-groups/{nodegroupName}/update-version"),
    ("UpdatePodIdentityAssociation", "/clusters/{clusterName}/pod-identity-associations/{associationId}"),
];

#[cfg(test)]
mod tests {
    use super::*;

    const REGION: &str = "us-east-1";
    const ACCOUNT: &str = "111122223333";
    const KEY_ID: &str = "1234abcd-12ab-34cd-56ef-1234567890ab";
    const KEY_ARN: &str = "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    /// A KMS store holding one key and the alias `alias/payments` of it.
    struct OneKey;

    impl KeyDirectory for OneKey {
        fn key_arn(&self, _region: &str, identifier: &str) -> Option<String> {
            matches!(identifier, KEY_ID | KEY_ARN | "alias/payments" | "arn:aws:kms:us-east-1:111122223333:alias/payments")
                .then(|| KEY_ARN.to_string())
        }
    }

    fn parts(method: &str, host: &str, path: &str) -> http::request::Parts {
        http::Request::builder()
            .method(method)
            .uri(path)
            .header("host", host)
            .body(())
            .expect("a well-formed request")
            .into_parts()
            .0
    }

    fn json_call(action: &str, body: &str) -> Resources {
        let operation = action.split_once(':').map_or(action, |(_, operation)| operation);
        resolve(action, operation, &parts("POST", "example.us-east-1.amazonaws.com", "/"), body.as_bytes(), REGION, ACCOUNT, &OneKey)
    }

    fn query_call(action: &str, form: &str) -> Resources {
        json_call(action, form)
    }

    fn rest_call(action: &str, operation: &str, method: &str, host: &str, path: &str) -> Resources {
        resolve(action, operation, &parts(method, host, path), b"", REGION, ACCOUNT, &OneKey)
    }

    fn named(arns: &[&str]) -> Resources {
        Resources::Named(arns.iter().map(|arn| arn.to_string()).collect())
    }

    fn unresolved(resources: &Resources) -> bool {
        matches!(resources, Resources::Unresolved(_))
    }

    /// The placeholders of `arn_format`, in order.
    fn placeholders_of(arn_format: &str) -> Vec<String> {
        let mut names = Vec::new();
        fill_format(arn_format, |name| {
            names.push(name.to_string());
            Some(String::new())
        })
        .expect("a well-formed ARN format");
        names
    }

    #[test]
    fn every_pinned_reference_defines_the_resource_types_its_actions_list() {
        for (service, _) in PINNED {
            let reference = reference(service).expect("a pinned reference");
            assert!(!reference.actions.is_empty(), "{service} lists no action");
            for (action, types) in &reference.actions {
                for resource_type in types {
                    assert!(!reference.formats(resource_type).is_empty(), "{service}:{action} lists {resource_type}, which has no ARN format");
                }
            }
        }
    }

    #[test]
    fn every_mapped_type_gives_each_placeholder_of_its_arn_formats_a_source() {
        for rules in SERVICES {
            let reference = reference(rules.prefix).expect("a pinned reference for every mapped service");
            for rule in rules.types {
                let formats = reference.formats(rule.resource_type);
                assert!(!formats.is_empty(), "{}: {} is not a resource type of the reference", rules.prefix, rule.resource_type);
                assert!(rule.placeholders.iter().any(|(name, _)| *name == rule.key), "{}: {} has no row for its key", rules.prefix, rule.resource_type);
                for arn_format in formats {
                    for name in placeholders_of(arn_format) {
                        let defaulted = matches!(name.as_str(), "Partition" | "Region" | "Account");
                        assert!(
                            defaulted || rule.placeholders.iter().any(|(mapped, _)| *mapped == name),
                            "{}: {} leaves ${{{name}}} of {arn_format} without a row",
                            rules.prefix,
                            rule.resource_type
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn an_action_authorized_against_no_resource_type_is_decided_against_every_resource() {
        assert_eq!(query_call("ec2:DescribeInstances", "Action=DescribeInstances&Version=2016-11-15"), named(&["*"]));
        assert_eq!(json_call("ecr:GetAuthorizationToken", "{}"), named(&["*"]));
    }

    #[test]
    fn a_service_without_a_resource_table_is_unresolved() {
        assert!(unresolved(&json_call("sqs:SendMessage", r#"{"QueueUrl":"https://sqs/q"}"#)));
    }

    #[test]
    fn an_action_missing_from_the_reference_is_unresolved() {
        assert!(unresolved(&json_call("kms:ReEncrypt", r#"{"SourceKeyId":"1234abcd-12ab-34cd-56ef-1234567890ab"}"#)));
    }

    #[test]
    fn an_ecr_call_names_the_repository_its_body_names() {
        assert_eq!(
            json_call("ecr:CreateRepository", r#"{"repositoryName":"acme-tenants/web"}"#),
            named(&["arn:aws:ecr:us-east-1:111122223333:repository/acme-tenants/web"])
        );
        assert_eq!(
            json_call("ecr:DescribeImages", r#"{"repositoryName":"web","registryId":"444455556666"}"#),
            named(&["arn:aws:ecr:us-east-1:444455556666:repository/web"])
        );
        assert_eq!(
            json_call("ecr:TagResource", r#"{"resourceArn":"arn:aws:ecr:us-east-1:111122223333:repository/web","tags":[]}"#),
            named(&["arn:aws:ecr:us-east-1:111122223333:repository/web"])
        );
        assert!(unresolved(&json_call("ecr:DescribeRepositories", "{}")));
    }

    #[test]
    fn an_s3_call_names_its_bucket_path_style_and_its_object_virtual_hosted() {
        assert_eq!(
            rest_call("s3:ListBucket", "ListObjectsV2", "GET", "s3.us-east-1.amazonaws.com", "/acme-a?list-type=2"),
            named(&["arn:aws:s3:::acme-a"])
        );
        assert_eq!(
            rest_call("s3:GetObject", "GetObject", "GET", "acme-a.s3.us-east-1.amazonaws.com", "/reports/2026%20q4.txt"),
            named(&["arn:aws:s3:::acme-a/reports/2026 q4.txt"])
        );
        assert_eq!(
            rest_call("s3:PutObject", "PutObject", "PUT", "s3.amazonaws.com", "/acme-a/a/b.txt"),
            named(&["arn:aws:s3:::acme-a/a/b.txt"])
        );
        assert_eq!(rest_call("s3:ListAllMyBuckets", "ListBuckets", "GET", "s3.amazonaws.com", "/"), named(&["*"]));
    }

    #[test]
    fn an_s3_call_naming_no_object_of_an_object_action_is_unresolved() {
        assert!(unresolved(&rest_call("s3:DeleteObject", "DeleteObjects", "POST", "s3.us-east-1.amazonaws.com", "/acme-a?delete")));
    }

    #[test]
    fn a_kms_call_names_the_key_however_the_request_names_it() {
        assert_eq!(json_call("kms:Encrypt", &format!(r#"{{"KeyId":"{KEY_ID}"}}"#)), named(&[KEY_ARN]));
        assert_eq!(json_call("kms:Encrypt", &format!(r#"{{"KeyId":"{KEY_ARN}"}}"#)), named(&[KEY_ARN]));
        assert_eq!(json_call("kms:Encrypt", r#"{"KeyId":"alias/payments"}"#), named(&[KEY_ARN]));
        assert_eq!(
            json_call("kms:Encrypt", r#"{"KeyId":"0000aaaa-12ab-34cd-56ef-1234567890ab"}"#),
            named(&["arn:aws:kms:us-east-1:111122223333:key/0000aaaa-12ab-34cd-56ef-1234567890ab"])
        );
    }

    #[test]
    fn a_kms_alias_the_store_does_not_hold_is_unresolved() {
        assert!(unresolved(&json_call("kms:Encrypt", r#"{"KeyId":"alias/unknown"}"#)));
    }

    #[test]
    fn a_kms_alias_call_names_the_alias_and_its_key() {
        assert_eq!(
            json_call("kms:CreateAlias", &format!(r#"{{"AliasName":"alias/billing","TargetKeyId":"{KEY_ID}"}}"#)),
            named(&["arn:aws:kms:us-east-1:111122223333:alias/billing", KEY_ARN])
        );
        assert_eq!(
            json_call("kms:DeleteAlias", r#"{"AliasName":"alias/payments"}"#),
            named(&["arn:aws:kms:us-east-1:111122223333:alias/payments", KEY_ARN])
        );
    }

    #[test]
    fn an_eks_call_names_the_cluster_of_its_route() {
        let host = "eks.us-east-1.amazonaws.com";
        assert_eq!(
            rest_call("eks:DescribeCluster", "DescribeCluster", "GET", host, "/clusters/acme-a"),
            named(&["arn:aws:eks:us-east-1:111122223333:cluster/acme-a"])
        );
        assert_eq!(
            rest_call("eks:ListUpdates", "ListUpdates", "GET", host, "/clusters/acme-a/updates"),
            named(&["arn:aws:eks:us-east-1:111122223333:cluster/acme-a"])
        );
        assert_eq!(
            rest_call("eks:TagResource", "TagResource", "POST", host, "/tags/arn%3Aaws%3Aeks%3Aus-east-1%3A111122223333%3Acluster%2Facme-a"),
            named(&["arn:aws:eks:us-east-1:111122223333:cluster/acme-a"])
        );
    }

    #[test]
    fn an_eks_node_group_whose_arn_needs_an_id_the_request_lacks_is_unresolved() {
        let host = "eks.us-east-1.amazonaws.com";
        assert!(unresolved(&rest_call("eks:DescribeNodegroup", "DescribeNodegroup", "GET", host, "/clusters/acme-a/node-groups/workers")));
        assert!(unresolved(&rest_call("eks:ListUpdates", "ListUpdates", "GET", host, "/clusters/acme-a/updates?nodegroupName=workers")));
    }

    #[test]
    fn an_rds_call_names_every_resource_its_form_names() {
        assert_eq!(
            query_call("rds:DescribeDBInstances", "Action=DescribeDBInstances&Version=2014-10-31&DBInstanceIdentifier=acme-a"),
            named(&["arn:aws:rds:us-east-1:111122223333:db:acme-a"])
        );
        assert_eq!(
            query_call(
                "rds:CreateDBInstance",
                "Action=CreateDBInstance&DBInstanceIdentifier=acme-a&Engine=mysql&DBParameterGroupName=acme-pg&DBSubnetGroupName=acme-net"
            ),
            named(&[
                "arn:aws:rds:us-east-1:111122223333:db:acme-a",
                "arn:aws:rds:us-east-1:111122223333:pg:acme-pg",
                "arn:aws:rds:us-east-1:111122223333:subgrp:acme-net",
            ])
        );
        assert!(unresolved(&query_call("rds:DescribeDBInstances", "Action=DescribeDBInstances&Version=2014-10-31")));
    }

    #[test]
    fn an_elasticache_call_names_its_parameter_group() {
        assert_eq!(
            query_call(
                "elasticache:CreateCacheParameterGroup",
                "Action=CreateCacheParameterGroup&CacheParameterGroupName=acme-a&CacheParameterGroupFamily=redis7&Description=x"
            ),
            named(&["arn:aws:elasticache:us-east-1:111122223333:parametergroup:acme-a"])
        );
    }

    #[test]
    fn a_logs_call_names_its_log_group_by_name_or_arn() {
        assert_eq!(
            json_call("logs:CreateLogGroup", r#"{"logGroupName":"acme-a"}"#),
            named(&["arn:aws:logs:us-east-1:111122223333:log-group:acme-a"])
        );
        assert_eq!(
            json_call(
                "logs:GetLogEvents",
                r#"{"logGroupIdentifier":"arn:aws:logs:us-east-1:111122223333:log-group:acme-a","logStreamName":"web/1"}"#
            ),
            named(&["arn:aws:logs:us-east-1:111122223333:log-group:acme-a:log-stream:web/1"])
        );
        assert!(unresolved(&json_call("logs:CreateDelivery", r#"{"deliverySourceName":"x","deliveryDestinationArn":"y"}"#)));
    }

    #[test]
    fn an_ec2_call_names_each_resource_of_a_list() {
        assert_eq!(
            query_call("ec2:TerminateInstances", "Action=TerminateInstances&InstanceId.1=i-0a&InstanceId.2=i-0b"),
            named(&["arn:aws:ec2:us-east-1:111122223333:instance/i-0a", "arn:aws:ec2:us-east-1:111122223333:instance/i-0b"])
        );
        assert_eq!(
            query_call("ec2:DeleteSecurityGroup", "Action=DeleteSecurityGroup&GroupId=sg-0a"),
            named(&["arn:aws:ec2:us-east-1:111122223333:security-group/sg-0a"])
        );
    }

    #[test]
    fn an_ec2_call_listing_a_resource_type_the_table_does_not_map_is_unresolved() {
        assert!(unresolved(&query_call("ec2:RunInstances", "Action=RunInstances&ImageId=ami-0a&MinCount=1&MaxCount=1")));
    }

    #[test]
    fn a_form_field_is_read_by_its_member_name() {
        assert_eq!(form_member_name("DBInstanceIdentifier"), Some("DBInstanceIdentifier"));
        assert_eq!(form_member_name("InstanceId.3"), Some("InstanceId"));
        assert_eq!(form_member_name("DBSecurityGroups.member.1"), Some("DBSecurityGroups"));
        assert_eq!(form_member_name("Filter.1.Name"), None);
        assert_eq!(form_member_name("Tags.member.1.Key"), None);
    }
}
