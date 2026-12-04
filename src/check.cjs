'use strict';

const { randomBytes } = require('node:crypto');
const { MAX_TOKEN_BYTES, appraise, contextSchema } = require('./policy.cjs');

async function requestAppraisal(url, challenge) {
  const response = await fetch(url, {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(5000),
    headers: { 'Content-Type': 'application/json', Accept: 'application/jwt' },
    body: JSON.stringify(challenge),
  });
  if (!response.ok || response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/jwt' ||
      Number(response.headers.get('content-length')) > MAX_TOKEN_BYTES || !response.body) {
    await response.body?.cancel();
    throw new Error('Verifier did not return a compact signed appraisal');
  }
  const chunks = [];
  let length = 0;
  for await (const chunk of response.body) {
    length += chunk.length;
    if (length > MAX_TOKEN_BYTES) throw new Error('Appraisal exceeds the size limit');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

class ApprovalRefusal extends Error {
  constructor(message, kind = 'client') {
    super(message);
    this.kind = kind;
  }
}

async function checkGpuLease(settings, context) {
  const request = contextSchema.parse(context);
  const enrollment = settings.devices.get(request.deviceId);
  if (!enrollment) throw new ApprovalRefusal('Server has no enrollment');
  const { policy, policySha256 } = enrollment;
  if (policy.organizationId !== request.organizationId) {
    throw new ApprovalRefusal('Server is reserved for a different tenant');
  }
  if (policy.exp <= Date.now() / 1000) throw new ApprovalRefusal('The tenant policy has expired');
  const challenge = { ...request, policySha256, nonce: randomBytes(32).toString('base64url') };
  let token;
  try {
    token = await requestAppraisal(settings.verifierUrl, challenge);
  } catch {
    throw new ApprovalRefusal('GPU verifier unavailable or response unreadable', 'server');
  }
  let decision;
  try {
    decision = await appraise(token, settings.verifierKey, challenge, policy);
  } catch {
    throw new ApprovalRefusal('Fresh signed GPU evidence and a current tenant policy are required');
  }
  if (decision.reason) throw new ApprovalRefusal(decision.reason);
  return { challenge, policyRevision: policy.revision, profile: decision.profile, signedAppraisal: token };
}

module.exports = { ApprovalRefusal, checkGpuLease };
