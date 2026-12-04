'use strict';

const { createHash, createPublicKey } = require('node:crypto');
const { jwtVerify, SignJWT } = require('jose');
const { z } = require('zod');

const PLUGIN_ID = 'gpu-approval';
const POLICY_TYPE = 'nawa-gpu-policy+jwt';
const APPRAISAL_TYPE = 'nawa-gpu-appraisal+jwt';
const MAX_AGE_SECONDS = 60;
const MAX_TOKEN_BYTES = 128 * 1024;
const id = z.string().min(1).max(256);
const hash = z.string().regex(/^[a-f0-9]{64}$/);
const timestamp = z.number().int().nonnegative().safe();
const contextSchema = z.object({
  organizationId: id, deviceId: id, jobId: id, purpose: z.enum(['provision', 'return-to-service']),
}).strict();
const unique = (items) => new Set(items).size === items.length;
const deviceList = (schema) => z.array(schema).min(1).max(256)
  .refine((items) => unique(items.map((gpu) => gpu.id)), 'Duplicate GPU identity');

const firmwareReferences = z.union([hash, z.object({ vbios: hash, driver: hash }).strict()]);
const gpuInventory = deviceList(z.object({ id, firmware: firmwareReferences }).strict());
const profile = z.object({ name: id, gpus: gpuInventory }).strict();
const securityVersion = z.number().int().min(0).max(0xffffffff);
const caliptraComponent = z.object({
  role: id, stage: z.enum(['fmc', 'runtime']), identitySha256: hash, referenceSha256: hash,
}).strict();
const policySchema = z.object({
  organizationId: id, deviceId: id, revision: z.number().int().positive().safe(),
  exp: timestamp, profiles: z.array(profile).min(1).max(32)
    .refine((items) => unique(items.map((item) => item.name)), 'Duplicate profile name'),
  caliptra: caliptraComponent.extend({ minSvn: securityVersion }).optional(),
}).strict();
const appraisalSchema = contextSchema.extend({
  nonce: z.string().length(43),
  policySha256: hash, iat: timestamp, exp: timestamp, verdict: z.literal('pass'),
  gpus: gpuInventory, caliptra: caliptraComponent.extend({ svn: securityVersion }).optional(),
}).strict();

function isVerifierUrl(value) {
  try {
    const url = new URL(value);
    const loopback = ['127.0.0.1', '[::1]'].includes(url.hostname);
    return !url.username && !url.password && !url.hash &&
      (url.protocol === 'https:' || (loopback && url.protocol === 'http:'));
  } catch {
    return false;
  }
}

const pem = z.string().max(2048).startsWith('-----BEGIN PUBLIC KEY-----');
const enrollment = z.object({
  deviceId: id, organizationId: id, tenantPublicKey: pem,
  signedPolicy: z.string().min(1).max(MAX_TOKEN_BYTES),
}).strict();
const configSchema = z.object({
  verifierUrl: z.string().url().refine(isVerifierUrl, 'Use HTTPS or an IP loopback sidecar'),
  verifierPublicKey: pem,
  devices: z.array(enrollment).min(1)
    .refine((items) => unique(items.map((entry) => entry.deviceId)), 'Duplicate protected server'),
}).strict();

function publicKey(pemText) {
  const key = createPublicKey(pem.parse(pemText));
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('Expected an Ed25519 public key');
  return key;
}

function policyHash(token) {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

async function signPolicy(input, privateKey) {
  const policy = policySchema.parse(input);
  if (privateKey.type !== 'private' || privateKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('Expected an Ed25519 private signing key');
  }
  if (policy.exp <= Date.now() / 1000) throw new Error('The policy has expired');
  const token = await new SignJWT(policy).setProtectedHeader({ alg: 'EdDSA', typ: POLICY_TYPE }).sign(privateKey);
  if (token.length > MAX_TOKEN_BYTES) throw new Error('The policy exceeds the size limit');
  return token;
}

async function loadSettings(input) {
  const config = configSchema.parse(input);
  const devices = new Map();
  for (const entry of config.devices) {
    const { payload } = await jwtVerify(entry.signedPolicy, publicKey(entry.tenantPublicKey), {
      algorithms: ['EdDSA'], typ: POLICY_TYPE, requiredClaims: ['exp'],
    });
    const policy = policySchema.parse(payload);
    if (entry.organizationId !== policy.organizationId || entry.deviceId !== policy.deviceId) {
      throw new Error('The signed policy belongs to a different tenant or server');
    }
    devices.set(entry.deviceId, { policy, policySha256: policyHash(entry.signedPolicy) });
  }
  return { devices, verifierUrl: config.verifierUrl, verifierKey: publicKey(config.verifierPublicKey) };
}

function sameFirmware(expected, actual) {
  if (typeof expected === 'string' || typeof actual === 'string') return expected === actual;
  return expected.vbios === actual.vbios && expected.driver === actual.driver;
}

async function appraise(token, key, challenge, policy) {
  const { payload } = await jwtVerify(token, key, {
    algorithms: ['EdDSA'], typ: APPRAISAL_TYPE, requiredClaims: ['iat', 'exp'], maxTokenAge: MAX_AGE_SECONDS,
  });
  const observation = appraisalSchema.parse(payload);
  if (observation.exp <= observation.iat || observation.exp - observation.iat > MAX_AGE_SECONDS) {
    throw new Error('Invalid appraisal lifetime');
  }
  for (const field of ['organizationId', 'deviceId', 'jobId', 'purpose', 'nonce', 'policySha256']) {
    if (observation[field] !== challenge[field]) throw new Error('Appraisal is for a different request');
  }
  if (policy.exp <= Date.now() / 1000) throw new Error('The tenant policy has expired');
  if (policy.caliptra) {
    const required = policy.caliptra;
    const reported = observation.caliptra;
    if (!reported) return { reason: 'Caliptra evidence is required for this server' };
    if (reported.role !== required.role || reported.stage !== required.stage || reported.identitySha256 !== required.identitySha256) {
      return { reason: 'Caliptra component identity or firmware stage needs tenant approval' };
    }
    if (reported.referenceSha256 !== required.referenceSha256 || reported.svn < required.minSvn) {
      return { reason: 'Caliptra firmware reference or security version needs tenant approval' };
    }
  }
  const observed = new Map(observation.gpus.map((gpu) => [gpu.id, gpu.firmware]));
  const inventories = policy.profiles.filter(({ gpus }) =>
    gpus.length === observed.size && gpus.every((gpu) => observed.has(gpu.id)));
  if (!inventories.length) return { reason: 'GPU inventory needs tenant approval' };
  const approved = inventories.find(({ gpus }) => gpus.every((gpu) => sameFirmware(gpu.firmware, observed.get(gpu.id))));
  return approved ? { profile: approved.name } : { reason: 'Active GPU firmware combination needs tenant approval' };
}

module.exports = {
  PLUGIN_ID, APPRAISAL_TYPE, MAX_TOKEN_BYTES, configSchema, contextSchema, signPolicy, loadSettings, appraise,
};
