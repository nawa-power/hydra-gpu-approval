'use strict';

const { createHash, generateKeyPairSync, randomBytes } = require('node:crypto');
const { SignJWT } = require('jose');
const { APPRAISAL_TYPE, signPolicy } = require('../src/policy.cjs');

const now = () => Math.floor(Date.now() / 1000);
const digest = (text) => createHash('sha256').update(text).digest('hex');
// These three reference digests are synthetic. The host test separately verifies NVIDIA's signed archived identities.
const FW_A = digest('fixture firmware manifest A');
const FW_B = digest('fixture firmware manifest B');
const FW_C = digest('fixture firmware manifest C');
const keyPair = () => generateKeyPairSync('ed25519');
const publicPem = (key) => key.export({ type: 'spki', format: 'pem' }).toString();

function policyFor(ids, revision = 1) {
  return { organizationId: 'test-tenant', deviceId: 'test-server', revision, exp: now() + 1800,
    profiles: [{ name: 'release-A', gpus: observations(ids, FW_A) }, { name: 'release-B', gpus: observations(ids, FW_B) }] };
}

async function settingsFor(policy, tenant, verifier, url = 'https://verifier.example.test/gpu') {
  return { verifierUrl: url, verifierPublicKey: publicPem(verifier.publicKey), devices: [{
    deviceId: policy.deviceId, organizationId: policy.organizationId,
    tenantPublicKey: publicPem(tenant.publicKey), signedPolicy: await signPolicy(policy, tenant.privateKey),
  }] };
}

function challengeFor(enrollment) {
  return { deviceId: enrollment.policy.deviceId, organizationId: enrollment.policy.organizationId, jobId: 'test-job',
    purpose: 'provision', policySha256: enrollment.policySha256, nonce: randomBytes(32).toString('base64url') };
}

function observations(ids, firmware = FW_A) {
  return ids.map((id) => ({ id, firmware }));
}

async function appraisalFor(request, gpus, key, claims = {}, type = APPRAISAL_TYPE) {
  return new SignJWT({ ...request, gpus, verdict: 'pass', iat: now(), exp: now() + 30, ...claims })
    .setProtectedHeader({ alg: 'EdDSA', typ: type }).sign(key);
}

module.exports = { now, FW_A, FW_B, FW_C, keyPair, publicPem, policyFor, settingsFor, challengeFor, observations, appraisalFor };
