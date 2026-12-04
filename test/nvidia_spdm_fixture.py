"""Check the certificate path, nonce and report signature in the pinned NVIDIA fixtures."""

import hashlib
import re
import ssl
import subprocess


# SHA-256 of DEVICE_ROOT_CERT in the SDK's src/internal/certs.h at 11b2bfeb42a1158aa08744603ecb239ccb3d2265.
DEVICE_ROOT_SHA256 = "102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48"
DMTF_DEVICE_INFO = re.compile(rb"1\.3\.6\.1\.4\.1\.412\.274\.1\s*:+\s*(NVIDIA:[A-Z0-9]+:[0-9A-F]+)\b")
PEM_CERTIFICATE = re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def openssl(*args, data=None):
    result = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if result.returncode:
        detail = (result.stderr + result.stdout).decode(errors="replace").strip()
        raise ValueError(f"OpenSSL {args[0]} failed: {detail}")
    return result.stdout


def verified_identity(certificate, report, nonce, gpu_model, work):
    chain = PEM_CERTIFICATE.findall(certificate)
    if len(chain) != 5:
        raise ValueError("Expected the fixture’s five-certificate device chain")
    root_der = ssl.PEM_cert_to_DER_cert(chain[-1].decode("ascii"))
    if hashlib.sha256(root_der).hexdigest() != DEVICE_ROOT_SHA256:
        raise ValueError("The certificate chain ends at an unexpected root")

    root = work / "root.pem"
    intermediates = work / "intermediates.pem"
    leaf = work / "leaf.pem"
    root.write_bytes(chain[-1])
    intermediates.write_bytes(b"\n".join(chain[1:-1]))
    leaf.write_bytes(chain[0])
    openssl("verify", "-no-CApath", "-no-CAstore", "-CAfile", root,
            "-untrusted", intermediates, leaf)

    # The SDK verifies SHA-384 over the captured request and response. The last
    # 96 bytes are the P-384 signature in raw r || s format.
    if len(report) < 36 + 96 or report[:4] != bytes.fromhex("11e001ff"):
        raise ValueError("Unexpected SPDM measurement report")
    if len(nonce) != 32 or report[4:36] != nonce:
        raise ValueError("The nonce in the signed request differs from the archived nonce")
    signed, signature = report[:-96], report[-96:]
    config = work / "signature.cnf"
    config.write_text("asn1=SEQUENCE:signature\n[signature]\n"
                      f"r=INTEGER:0x{signature[:48].hex()}\n"
                      f"s=INTEGER:0x{signature[48:].hex()}\n")
    der_signature = work / "signature.der"
    openssl("asn1parse", "-genconf", config, "-out", der_signature, "-noout")
    public_key = work / "public.pem"
    public_key.write_bytes(openssl("x509", "-in", leaf, "-pubkey", "-noout"))
    openssl("dgst", "-sha384", "-verify", public_key, "-signature", der_signature, data=signed)

    san = openssl("x509", "-in", leaf, "-noout", "-ext", "subjectAltName")
    device_info = DMTF_DEVICE_INFO.findall(san)
    if len(device_info) != 1:
        raise ValueError("Expected one DMTF device identity in the leaf certificate")
    identity = device_info[0].decode("ascii")
    if identity.split(":")[1] != gpu_model:
        raise ValueError("The signed device identity has a different GPU model")
    return identity
