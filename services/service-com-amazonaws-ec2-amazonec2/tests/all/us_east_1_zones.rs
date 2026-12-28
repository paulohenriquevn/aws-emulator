// SPDX-License-Identifier: CC0-1.0

//! us-east-1 reports the Availability Zones AWS reports for it, and its restricted zone is
//! the one AWS restricts.
//!
//! The expectations are what AWS answered on 2026-12-28 in one account:
//! `DescribeAvailabilityZones` listed six zones, `us-east-1a` to `us-east-1f`, with the zone
//! ids `use1-az1`, `use1-az2`, `use1-az4`, `use1-az6`, `use1-az3` and `use1-az5`, and
//! `DescribeInstanceTypeOfferings` offered `t3.large` in every zone but `us-east-1e`. A
//! model with three zones whose last one lacked the current generation refused a node group
//! of `t3.large` across `us-east-1a`, `us-east-1b` and `us-east-1c` on the staging rebuild,
//! where AWS launches it.

use std::collections::BTreeSet;

use service_com_amazonaws_ec2_amazonec2 as ec2;
use smithy_server_runtime::MultiServiceRouter;

use super::ec2_query::{call, elements, error_code, error_message, filters};

const REGION: &str = "us-east-1";

/// An image id of the right shape; which image a launch names has no bearing on its zone.
const AMI: &str = "ami-0123456789abcdef0";

/// The zones and zone ids AWS reported, in zone order.
const ZONES: [(&str, &str); 6] = [
    ("us-east-1a", "use1-az1"),
    ("us-east-1b", "use1-az2"),
    ("us-east-1c", "use1-az4"),
    ("us-east-1d", "use1-az6"),
    ("us-east-1e", "use1-az3"),
    ("us-east-1f", "use1-az5"),
];

/// The instance types AWS offered in `us-east-1e` on 2026-12-28.
const US_EAST_1E_OFFERINGS: [&str; 69] = [
    "c3.2xlarge", "c3.4xlarge", "c3.8xlarge", "c3.large", "c3.xlarge", "c4.2xlarge",
    "c4.4xlarge", "c4.8xlarge", "c4.large", "c4.xlarge", "d2.2xlarge", "d2.4xlarge",
    "d2.8xlarge", "d2.xlarge", "f2.12xlarge", "f2.48xlarge", "i2.2xlarge", "i2.4xlarge",
    "i2.8xlarge", "i2.xlarge", "i3.16xlarge", "i3.2xlarge", "i3.4xlarge", "i3.8xlarge",
    "i3.large", "i3.xlarge", "i4i.12xlarge", "i4i.16xlarge", "i4i.24xlarge", "i4i.2xlarge",
    "i4i.32xlarge", "i4i.4xlarge", "i4i.8xlarge", "i4i.large", "i4i.metal", "i4i.xlarge",
    "m3.2xlarge", "m3.large", "m3.medium", "m3.xlarge", "m4.10xlarge", "m4.16xlarge",
    "m4.2xlarge", "m4.4xlarge", "m4.large", "m4.xlarge", "p5.48xlarge", "p5.4xlarge",
    "p5e.48xlarge", "r3.2xlarge", "r3.4xlarge", "r3.8xlarge", "r3.large", "r3.xlarge",
    "r4.16xlarge", "r4.2xlarge", "r4.4xlarge", "r4.8xlarge", "r4.large", "r4.xlarge",
    "t2.2xlarge", "t2.large", "t2.medium", "t2.micro", "t2.nano", "t2.small", "t2.xlarge",
    "x1.16xlarge", "x1.32xlarge",
];

/// One `RunInstances` of a single `instance_type` instance placed in `zone`.
async fn launch(router: &MultiServiceRouter, instance_type: &str, zone: &str) -> (u16, String) {
    let params = vec![
        ("ImageId".to_string(), AMI.to_string()),
        ("MinCount".to_string(), "1".to_string()),
        ("MaxCount".to_string(), "1".to_string()),
        ("InstanceType".to_string(), instance_type.to_string()),
        ("Placement.AvailabilityZone".to_string(), zone.to_string()),
    ];
    call(router, REGION, "RunInstances", &params).await
}

/// `DescribeAvailabilityZones` reports the six zones of us-east-1 with the ids AWS gave them.
#[tokio::test]
async fn us_east_1_reports_six_zones_with_their_zone_ids() {
    let (router, _engine) = super::ec2_query::emulator();
    let (status, body) = call(&router, REGION, "DescribeAvailabilityZones", &[]).await;
    assert_eq!(status, 200, "expected 200, got {status} {body}");
    let names = elements(&body, "zoneName");
    let ids = elements(&body, "zoneId");
    let reported: Vec<(String, String)> = names.into_iter().zip(ids).collect();
    let expected: Vec<(String, String)> = ZONES
        .iter()
        .map(|(name, id)| ((*name).to_string(), (*id).to_string()))
        .collect();
    assert_eq!(reported, expected, "expected the zones AWS reports, got {body}");
}

/// A `t3.large` launches in every zone of us-east-1 but `us-east-1e`, `us-east-1c` among them.
#[tokio::test]
async fn a_t3_large_launches_in_us_east_1c() {
    let (router, _engine) = super::ec2_query::emulator();
    for (zone, _) in ZONES.iter().filter(|(zone, _)| *zone != "us-east-1e") {
        let (status, body) = launch(&router, "t3.large", zone).await;
        assert_eq!(
            status, 200,
            "case {zone}: AWS launches a t3.large here, got {status} {body}"
        );
    }
}

/// A `t3.large` launch in `us-east-1e` is refused with the code and the sentence AWS answers,
/// which names the zones that offer the type.
#[tokio::test]
async fn a_t3_large_launch_in_us_east_1e_is_refused_as_aws_refuses_it() {
    let (router, _engine) = super::ec2_query::emulator();
    let (status, body) = launch(&router, "t3.large", "us-east-1e").await;
    assert_eq!(status, 400, "expected 400, got {status} {body}");
    assert_eq!(error_code(&body), "Unsupported", "expected Unsupported, got {body}");
    assert_eq!(
        error_message(&body),
        "Your requested instance type (t3.large) is not supported in your requested \
         Availability Zone (us-east-1e). Please retry your request by not specifying an \
         Availability Zone or choosing us-east-1a, us-east-1b, us-east-1c, us-east-1d, \
         us-east-1f.",
        "expected the sentence AWS answers, got {body}"
    );
}

/// `DescribeInstanceTypeOfferings` reports for `us-east-1e`, by name and by id, exactly the
/// types AWS offers there that the model's catalog declares, and a launch of one of them
/// there succeeds.
#[tokio::test]
async fn us_east_1e_offers_the_types_aws_offers_there() {
    let (router, _engine) = super::ec2_query::emulator();
    let catalog: BTreeSet<&str> = ec2::ops::types::INSTANCE_TYPE_VALUES.iter().copied().collect();
    let expected: BTreeSet<String> = US_EAST_1E_OFFERINGS
        .iter()
        .filter(|instance_type| catalog.contains(*instance_type))
        .map(|instance_type| (*instance_type).to_string())
        .collect();
    assert!(
        expected.contains("t2.micro") && expected.contains("m4.large"),
        "the catalog must declare the common types of the zone, got {expected:?}"
    );

    for (location_type, location) in [
        ("availability-zone", "us-east-1e"),
        ("availability-zone-id", "use1-az3"),
    ] {
        let mut params = vec![("LocationType".to_string(), location_type.to_string())];
        params.extend(filters(&[("location", &[location])]));
        let mut reported = BTreeSet::new();
        let mut next_token: Option<String> = None;
        loop {
            let mut page = params.clone();
            if let Some(token) = &next_token {
                page.push(("NextToken".to_string(), token.clone()));
            }
            let (status, body) =
                call(&router, REGION, "DescribeInstanceTypeOfferings", &page).await;
            assert_eq!(status, 200, "case {location}: expected 200, got {status} {body}");
            reported.extend(elements(&body, "instanceType"));
            next_token = super::ec2_query::element(&body, "nextToken");
            if next_token.is_none() {
                break;
            }
        }
        assert_eq!(
            reported, expected,
            "case {location}: expected the offerings AWS reports; missing {:?}, unexpected {:?}",
            expected.difference(&reported).collect::<Vec<_>>(),
            reported.difference(&expected).collect::<Vec<_>>()
        );
    }

    let (status, body) = launch(&router, "m4.large", "us-east-1e").await;
    assert_eq!(status, 200, "AWS launches an m4.large in us-east-1e, got {status} {body}");
}
