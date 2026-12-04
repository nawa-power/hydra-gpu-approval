# Tenant approval for GPU repairs in Hydra OS

Nawa Power maintains this plug-in for operators and tenants of leased GPU servers.

A tenant enrolls the GPU identities and firmware it accepts for a leased server. On a new provisioning request, this Hydra OS 1.8.1 plug-in challenges a verifier, checks the signed response against the tenant’s signed policy and vetoes unapproved hardware. After maintenance on an existing lease, an operator can run the same check with a separate return-to-service command. A full provisioning request and a maintenance check each require their own fresh evidence. [Hydra lifecycle hooks](https://github.com/Hydra-Host/Hydra-OS/blob/0e9ae69ad8809ad8b7f493b9256af9f853744b75/apps/docs/content/extend/events-gates-and-host-services.mdx#L44-L60)

## Licensing

Copyright © 2026 Nawa Power. Nawa Power offers its plug-in under the PolyForm Free Trial License 1.0.0. You can evaluate it for a particular application for up to 31 consecutive calendar days. For production use, customer-facing hosting, redistribution or a longer trial, contact murtaza@nawapower.com for a separate license. [Full license](LICENSE)

Third-party dependencies and test inputs retain their upstream licenses.

## Run the tests

Use Node 24.13.1 or newer in the 24.x line, npm, Python 3, tar and OpenSSL 3 or 4 on the path. The first host test downloads digest-pinned public inputs. Subsequent runs use the checked local cache. From the source directory run

```sh
npm ci
npm test
```

When starting from the extracted npm tarball, use `npm install` in place of `npm ci`. The source checkout includes the development lockfile. Run `npm pack` from the checkout to build the operator tarball.

| Suite | What it checks |
| --- | --- |
| `npm run test:unit` | Policy signatures, exact GPU membership, whole-server firmware combinations, expiration and binding to the tenant, server, job, purpose, policy and nonce. |
| `npm run test:host` | Packs and extracts the real npm package, opens Hydra’s operator root, discovers the manifest and loads its Nest module on Hydra’s actual gate bus. Exercises the two CLIs, operator override, concurrent requests and verifier failure. |
| `npm run test:hardware` | Sends read-only challenges to a verifier you explicitly configure for one enrolled server. An expected rejection must have the requested cause. An unreachable verifier fails the experiment. |

The local replay verifies four archived NVIDIA Hopper report signatures and certificate paths, then enrolls three GPU identities and substitutes the fourth. It checks a Caliptra test identity request and the two certificate issuer links through first mutable code (FMC). The test verifier has its own ephemeral signing key. The firmware references, security versions, server enrollment and maintenance events are fixtures. Fresh device reports, current vendor endorsements, physical assignment and key delivery require hardware and an independent tenant key service. [NVIDIA Hopper capture](https://github.com/NVIDIA/attestation-sdk/blob/11b2bfeb42a1158aa08744603ecb239ccb3d2265/common-test-data/serialized_test_evidence/multi_gpu_hopper.json) · [Caliptra fixtures](https://github.com/chipsalliance/caliptra-sw/tree/ad0c505d0ac33dcbc84d88465463a164d8da04ce/test/tests/caliptra_integration_tests/smoke_testdata)

The Rubin replay verifies the archived GR100 report signature, its five-certificate path to the pinned NVIDIA device root, and the nonce in the signed transcript. It reads the device identity from the leaf certificate and uses that identity in a signed test policy on Hydra’s gate. A changed driver reference is rejected. The suite also confirms that the archived report cannot answer a different challenge. [NVIDIA Rubin capture](https://github.com/NVIDIA/attestation-sdk/blob/11b2bfeb42a1158aa08744603ecb239ccb3d2265/nv-attestation-sdk-cpp/unit-tests/testdata/sample_attestation_data/rubin_evidence.cmw.json)

For a new approval rule, add a passing and a refusing case to `test/policy.test.cjs`. For behavior that depends on Hydra or the verifier, add a scenario to `test/host.test.cjs` and send it through `provision`. The signed fixture helpers live in `test/fixtures.cjs`. Pin the source and digest of any new vendor sample in `test/prepare-host.cjs`.

## Configure the tenant and verifier

Each policy names a Hydra organization and device, an increasing revision, an expiration in Unix seconds and one or more complete GPU inventories. A replacement must appear in an approved inventory. During an update a mixed firmware state is eligible only if the tenant explicitly signs that exact combination. The optional `caliptra` entry requires one specific component and firmware stage on that server, across all approved GPU profiles.

A GPU’s `firmware` field accepts a single manifest digest or an object with separate `vbios` and `driver` digests. Use the object for a Rubin profile that requires both signed reference manifests. The verifier supplies the same form, and the gate checks both named values. Each digest, including Caliptra’s `referenceSha256`, is SHA-256 over the exact vendor-signed manifest bytes used to appraise the active measurements. NVIDIA’s public Rubin example exercises distinct VBIOS and driver reference manifests. [NVIDIA Rubin reference test](https://github.com/NVIDIA/attestation-sdk/blob/11b2bfeb42a1158aa08744603ecb239ccb3d2265/nv-attestation-sdk-cpp/unit-tests/test_local_corim_verifier.cpp#L980-L1035)

A Caliptra component’s `identitySha256` is the SHA-256 digest of its manufacturer-endorsed IDevID public key’s DER SubjectPublicKeyInfo. `minSvn` is the minimum accepted active security version for the specified stage. The verifier must establish the signed identity’s association with the enrolled server and role.

`examples/policy.json` illustrates the format with public test identities and synthetic references. Set a real expiry, replace the sample values with the enrollment you intend, and omit `caliptra` for a GPU-only policy. Sign in the tenant’s environment using an Ed25519 key. The hub receives the compact signed policy and the public key. For a disposable example policy run

```sh
jq '.exp = ((now | floor) + 3600)' examples/policy.json > policy.json
node bin/sign-policy.cjs policy.json tenant-private.pem > policy.jwt
```

Set `settings` in the Hydra operator file as shown below. Each PEM and the compact signature are single JSON string values. Merge this plug-in and its grant with the operator’s other entries. Save a copy of the inner `settings` object for the maintenance CLI.

```json
{
  "plugins": [{
    "package": "@nawapower/hydraos-plugin-gpu-approval",
    "enabled": true,
    "settings": {
      "verifierUrl": "https://verifier.example.org/gpu",
      "verifierPublicKey": "<Ed25519 verifier public PEM>",
      "devices": [{
        "organizationId": "example-tenant",
        "deviceId": "example-server",
        "tenantPublicKey": "<Ed25519 tenant public PEM>",
        "signedPolicy": "<compact JWT from policy.jwt, with the trailing newline removed>"
      }]
    }
  }],
  "grants": { "gpu-approval": ["gate:provision.authorize"] }
}
```

From a Hydra OS checkout, put the tarball in its operator-root build context. The package starts disabled. Build and deploy the hub image with the same signed enrollment on every replica. [Community plug-in installation](https://github.com/Hydra-Host/Hydra-OS/blob/0e9ae69ad8809ad8b7f493b9256af9f853744b75/apps/docs/content/extend/installing-plugins.mdx#L75-L99)

```sh
pnpm plugins:root init
cp /path/to/nawapower-hydraos-plugin-gpu-approval-0.2.1.tgz plugins/
pnpm --dir plugins add --save-exact file:./nawapower-hydraos-plugin-gpu-approval-0.2.1.tgz
docker buildx build --build-context operator-plugins=./plugins -f apps/api/Dockerfile .
```

Only enrolled servers enter this tenant approval gate. A protected request with missing, expired, unreadable or unapproved evidence gets a veto. Submit a new request after correcting the condition. Roll out a newly signed revision to authorize an update or replacement. The tenant’s separate key service should track the active policy revision and digest, including retirements. An operator controls the hub configuration and can restore an old, still-valid signed file.

## Connect the evidence verifier

The hub posts JSON with `organizationId`, `deviceId`, `jobId`, `purpose`, `policySha256` and `nonce` to `verifierUrl`. The nonce encodes 32 random bytes as unpadded base64url. `policySha256` covers the exact compact tenant-signed JWT. The purpose is `provision` or `return-to-service`. Use HTTPS, or `http://127.0.0.1` or `http://[::1]` for a local verifier sidecar. The request timeout is five seconds and the response limit is 128 KiB.

The verifier collects and validates fresh hardware evidence for this nonce, using pinned vendor trust anchors, current security status and approved reference manifests. It must establish which devices supplied the evidence and their association with the requested server independently of caller-controlled inventory. Return HTTP 200, `Content-Type: application/jwt` and a compact JWS with protected header `{"alg":"EdDSA","typ":"nawa-gpu-appraisal+jwt"}`. Its payload echoes all six request fields and adds `iat`, `exp`, `verdict: "pass"` and the complete `gpus` array. The response is valid for at most 60 seconds. The hub independently compares the signed observations to the tenant’s policy. For a Caliptra enrollment, include `caliptra` with the observed `role`, `stage`, `identitySha256`, `referenceSha256` and `svn`. Report a verifier failure if the hardware evidence cannot be authenticated.

For a Caliptra-enabled component, establish with the OEM which component and stage it measures, how to retrieve a nonce-bound attestation and which manufacturer endorsements and signed references to use. A supported MCU can advertise `Get Attestation` and its evidence formats. Its OCP EAT verifier is one possible implementation behind this contract. The plug-in consumes the resulting signed appraisal. [Caliptra MCU commands](https://chipsalliance.github.io/caliptra-mcu-sw/caliptra_common_commands.html#device-capabilities) · [OCP EAT appraisal](https://github.com/chipsalliance/caliptra-mcu-sw/blob/c75d478cf963119e516963d85452217a7c5e8800/ocp-eat-verifier/ocptoken/src/appraise.rs)

## First hardware trial

**Vera Rubin NVL72 is the primary hardware target.** Request a short, read-only session on one GPU in one non-production compute tray, directly or through the operator’s engineer. Record the tray SKU, firmware and driver build, confidential-compute mode, and supported evidence interface. Supply two different challenges and verify that the same Rubin GPU signs each challenge and presents the same endorsed device identity. NVIDIA’s reference architecture ties production deployment to the OEM configuration, firmware, software and attestation services. A supported H100 or H200 can exercise the common Hydra gate while Rubin access is arranged. [NVIDIA reference architecture](https://docs.nvidia.com/reference-architectures/vera-rubin-nvl72-ai-factory/system-hardware) · [NVIDIA Rubin collection tests](https://github.com/NVIDIA/attestation-sdk/blob/11b2bfeb42a1158aa08744603ecb239ccb3d2265/nv-attestation-cli/tests/collect_evidence_v2_arch_tests.cpp)

The first trial covers the challenged GPU. Qualifying the whole tray requires evidence for every enrolled GPU and a trusted association with that tray. For confidential execution, ask whether the Vera platform and running workload expose attestation on that build, including an Arm Realm token if Realms are enabled. Before releasing a test key, independently verify the workload, its recipient key and its assignment to the approved GPUs. If a maintenance window is already scheduled, keep the lease in maintenance and repeat the checks afterward. Testing a Caliptra condition also needs a component with OEM-backed evidence.

```sh
export HYDRA_GPU_TEST_SETTINGS=/path/to/settings.json
export HYDRA_GPU_TEST_DEVICE=the-enrolled-hydra-device-id
HYDRA_GPU_TEST_EXPECT=allow npm run test:hardware
```

| When | Expected result |
| --- | --- |
| Before maintenance | Two fresh challenges pass. The nonces and signed appraisals differ. |
| After an enrolled GPU is replaced | Run with `HYDRA_GPU_TEST_EXPECT=inventory`. Fresh signed evidence must show an actual inventory mismatch. |
| After a partial GPU update, or a Caliptra change | Run with `gpu-firmware`, `caliptra-identity` or `caliptra-firmware` as appropriate. The reason must match. Record the device-reported version and reference manifest. |
| After the tenant signs and activates the new policy | Run again with `allow`. Record the time from maintenance to approval. |

An operator can also run `node bin/check-return.cjs settings.json ORG_ID DEVICE_ID MAINTENANCE_ID`. Exit 0 prints a receipt containing the challenge, policy revision, matched profile and signed appraisal. Failure exits nonzero. Connect this check to the operator’s maintenance workflow before reopening the lease. Hydra 1.8.1 exposes the new-provisioning hook used here. The check for an existing lease is explicit.

**Keep secret delivery under tenant control.** Hydra supports an administrative override that skips gate handlers. The test demonstrates a bypassed provision produces no appraisal from this plug-in. For a model key, have the tenant’s KMS issue its own fresh challenge, enforce its current policy and verify the CPU/workload, attached GPU evidence and an attested recipient public key. On success it can wrap a disposable test key to that recipient. During the hardware trial, measure zero new releases after an unapproved change and one delivery to the approved session after re-enrollment. Capture proof of receipt and account separately for keys delivered before maintenance. Hardware attestation and tenant KMS delivery have yet to be exercised together in this project. [Hydra gate implementation](https://github.com/Hydra-Host/Hydra-OS/blob/0e9ae69ad8809ad8b7f493b9256af9f853744b75/apps/api/src/plugin-host/host-plugin-gate-bus.ts)
