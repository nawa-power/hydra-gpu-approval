"""Verify the identity and archived SPDM report in NVIDIA’s pinned Rubin CMW sample."""

import argparse
import base64
import hashlib
import json
import tempfile
from pathlib import Path

from nvidia_spdm_fixture import verified_identity


FIXTURE_SHA256 = "3b17d755f64638160a5ce133b3ecbe3840ad7b888d4cdb39c4a543e705d507e2"


def unpack(item, media_type):
    if not isinstance(item, list) or len(item) != 2 or item[0] != media_type:
        raise ValueError(f"Expected a {media_type} item in the CMW collection")
    encoded = item[1].encode("ascii")
    return base64.b64decode(encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True)


def replay(path, expected_nonce):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != FIXTURE_SHA256:
        raise ValueError("Expected NVIDIA’s pinned Rubin fixture")
    collection = json.loads(raw)
    gpu = collection["gpu_0"]
    nonce = unpack(collection["nonce"], "application/octet-stream")
    if unpack(gpu["nonce"], "application/octet-stream") != nonce:
        raise ValueError("The GPU and collection nonces differ")
    if expected_nonce is not None and nonce != bytes.fromhex(expected_nonce):
        raise ValueError("The archived report does not answer the supplied challenge")
    certificate = unpack(gpu["certificate"], "application/vnd.nvidia.pem-cert-chain")
    report = unpack(gpu["evidence"], "application/vnd.nvidia.spdm-measurement-transcript")
    with tempfile.TemporaryDirectory() as directory:
        identity = verified_identity(certificate, report, nonce, "GR100", Path(directory))
    return {"device_identity": identity, "archived_nonce": nonce.hex()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--challenge", help="Compare a hex-encoded challenge with the recorded nonce")
    args = parser.parse_args()
    try:
        print(json.dumps(replay(args.fixture, args.challenge)))
    except (OSError, ValueError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
