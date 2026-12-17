#!/usr/bin/env python3
"""Rebuild the pinned extract of the AWS Service Authorization Reference the IAM gate reads.

For each service the gate names resources of, the extract keeps what the gate needs and
nothing else: every action with the resource types it lists, every resource type with its
ARN formats, and where and when the data came from (`source`).

Usage:
    python3 fork/iam-gate/service-reference/refresh.py
        fetch the live reference from SERVICE_REFERENCE and rewrite the extracts
    python3 fork/iam-gate/service-reference/refresh.py --source-dir DIR --retrieved YYYY-MM-DD
        rebuild from files fetched earlier: DIR/index.json (the reference's service list)
        and DIR/v1/<service>.json, retrieved on the given date

Standard library only. The reference is data from the network: it is parsed as JSON and
only the fields named above are copied out of it.
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
import urllib.request
from pathlib import Path

SERVICE_REFERENCE = "https://servicereference.us-east-1.amazonaws.com/"
SERVICES = ("ec2", "ecr", "eks", "elasticache", "kms", "logs", "rds", "s3")
OUT_DIR = Path(__file__).resolve().parent
TIMEOUT_SECONDS = 60


def fetch_json(url: str):
    with urllib.request.urlopen(url, timeout=TIMEOUT_SECONDS) as response:
        return json.load(response)


def extract(service: str, document: dict, url: str, modified: int, retrieved: str) -> dict:
    if document.get("Name") != service:
        raise ValueError(f"{url} describes {document.get('Name')!r}, not {service!r}")
    actions = {}
    for action in document["Actions"]:
        actions[action["Name"]] = sorted(resource["Name"] for resource in action.get("Resources", []))
    resources = {resource["Name"]: list(resource["ARNFormats"]) for resource in document["Resources"]}
    for name, types in actions.items():
        for resource_type in types:
            if resource_type not in resources:
                raise ValueError(f"{service}:{name} lists resource type {resource_type!r}, which the reference does not define")
    modified_utc = datetime.datetime.fromtimestamp(modified, tz=datetime.timezone.utc)
    return {
        "source": {
            "url": url,
            "version": document["Version"],
            "modified": modified,
            "modified_utc": modified_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "retrieved": retrieved,
        },
        "actions": actions,
        "resources": resources,
    }


def render(extract_: dict) -> str:
    """JSON with one action or resource type per line, so a refresh diffs line by line."""
    lines = ["{", f'  "source": {json.dumps(extract_["source"], sort_keys=True)},']
    for section in ("actions", "resources"):
        entries = sorted(extract_[section].items())
        lines.append(f'  "{section}": {{')
        for index, (name, values) in enumerate(entries):
            comma = "," if index < len(entries) - 1 else ""
            lines.append(f"    {json.dumps(name)}: {json.dumps(values)}{comma}")
        lines.append("  }," if section == "actions" else "  }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source-dir", type=Path, help="rebuild from files fetched earlier instead of the network")
    parser.add_argument("--retrieved", help="the date (YYYY-MM-DD) the files in --source-dir were fetched")
    args = parser.parse_args()
    if args.source_dir is not None and args.retrieved is None:
        parser.error("--source-dir needs --retrieved")
    if args.source_dir is not None:
        index = json.loads((args.source_dir / "index.json").read_text())
        retrieved = datetime.date.fromisoformat(args.retrieved).isoformat()
    else:
        index = fetch_json(SERVICE_REFERENCE)
        retrieved = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    listed = {entry["service"]: entry for entry in index}
    for service in SERVICES:
        entry = listed.get(service)
        if entry is None:
            raise ValueError(f"the reference no longer lists {service!r}")
        url = entry["url"]
        if args.source_dir is not None:
            document = json.loads((args.source_dir / "v1" / f"{service}.json").read_text())
        else:
            document = fetch_json(url)
        out = OUT_DIR / f"{service}.json"
        out.write_text(render(extract(service, document, url, int(entry["modified"]), retrieved)))
        print(f"wrote {out.relative_to(OUT_DIR.parent.parent.parent)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
