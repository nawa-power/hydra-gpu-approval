"""Replay a GPU inventory comparison using NVIDIA's published Hopper fixture."""

import argparse
import base64
import hashlib
import json
import tempfile
from collections import Counter
from pathlib import Path

from nvidia_spdm_fixture import DEVICE_ROOT_SHA256, verified_identity


SDK_COMMIT = "11b2bfeb42a1158aa08744603ecb239ccb3d2265"
FIXTURE_SHA256 = "9cb4a41a9e0bec27923a779325dec8ed9d182a4b7605e429eb884ebed3f4542d"


def verified_hopper_identity(row, work):
    if row["arch"] != "HOPPER":
        raise ValueError("Expected a Hopper GPU")
    return verified_identity(
        base64.b64decode(row["certificate"], validate=True),
        base64.b64decode(row["evidence"], validate=True),
        bytes.fromhex(row["nonce"]), "GH100", work,
    )


def compare(expected, observed):
    counts = Counter(observed)
    missing = sorted(set(expected) - counts.keys())
    added = sorted(counts.keys() - set(expected))
    duplicates = sorted(device for device, count in counts.items() if count > 1)
    return {
        "decision": "hold_for_review" if missing or added or duplicates else "inventory_matches",
        "missing": missing,
        "added": added,
        "duplicates": duplicates,
    }


def replay(path):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != FIXTURE_SHA256:
        raise ValueError("Evidence differs from the published fixture pinned by this replay")
    with tempfile.TemporaryDirectory() as directory:
        identities = [verified_hopper_identity(row, Path(directory)) for row in json.loads(raw)]
    if len(identities) != 4 or len(set(identities)) != 4:
        raise ValueError("Expected four distinct devices")
    first, second, third, replacement = identities
    enrolled = [first, second, third]
    return {
        "scope": "offline inventory comparison with a hypothetical three-GPU enrollment",
        "nvidia_sdk_commit": SDK_COMMIT,
        "fixture_sha256": FIXTURE_SHA256,
        "pinned_device_root_sha256": DEVICE_ROOT_SHA256,
        "verified_report_signatures": len(identities),
        "verified_certificate_paths": len(identities),
        "device_identities": identities,
        "enrolled": enrolled,
        "cases": {
            "reordered": compare(enrolled, [third, first, second]),
            "same_model_replacement": compare(enrolled, [first, replacement, third]),
            "missing_device": compare(enrolled, [first, third]),
            "duplicate_report": compare(enrolled, [first, second, third, third]),
        },
        "outside_scope": ["live freshness", "revocation", "firmware measurements against reference values",
                          "physical rack or slot binding", "customer authorization", "production key release"],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path, help="NVIDIA multi_gpu_hopper.json at the pinned revision")
    args = parser.parse_args()
    try:
        print(json.dumps(replay(args.fixture), indent=2))
    except (OSError, ValueError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
