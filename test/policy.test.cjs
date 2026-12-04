'use strict';

const assert = require('node:assert/strict');
const { generateKeyPairSync } = require('node:crypto');
const { before, test } = require('node:test');
const { loadSettings, appraise, signPolicy } = require('../src/policy.cjs');
const { now, FW_A, FW_B, FW_C, keyPair, publicPem, policyFor, settingsFor, challengeFor,
  observations, appraisalFor } = require('./fixtures.cjs');

const ids = ['test-gpu-one', 'test-gpu-two'];
const tenant = keyPair();
const verifier = keyPair();
const policy = policyFor(ids);
let config, settings, challenge;
before(async () => {
  config = await settingsFor(policy, tenant, verifier);
  settings = await loadSettings(config);
  challenge = challengeFor(settings.devices.get(policy.deviceId));
});

async function evaluate(gpus, claims = {}, key = verifier.privateKey, type) {
  const token = await appraisalFor(challenge, gpus, key, claims, type);
  return appraise(token, settings.verifierKey, challenge, policy);
}

test('both complete tenant-approved firmware profiles pass, independent of enumeration order', async () => {
  assert.deepEqual(await evaluate(observations(ids.toReversed())), { profile: 'release-A' });
  assert.deepEqual(await evaluate(observations(ids, FW_B)), { profile: 'release-B' });
});

test('VBIOS and driver references are approved together and keep their respective roles', async () => {
  const pair = { vbios: FW_A, driver: FW_B };
  const paired = { ...policy, profiles: [{ name: 'paired', gpus: observations(ids, pair) }] };
  const loaded = await loadSettings(await settingsFor(paired, tenant, verifier));
  const request = challengeFor(loaded.devices.get(policy.deviceId));
  async function check(references) {
    const token = await appraisalFor(request, observations(ids, references), verifier.privateKey);
    return appraise(token, loaded.verifierKey, request, paired);
  }
  assert.deepEqual(await check({ driver: FW_B, vbios: FW_A }), { profile: 'paired' });
  for (const changed of [FW_A, { vbios: FW_C, driver: FW_B }, { vbios: FW_A, driver: FW_C }, { vbios: FW_B, driver: FW_A }]) {
    assert.match((await check(changed)).reason, /firmware combination/);
  }
  for (const incomplete of [{ vbios: FW_A }, { driver: FW_B }]) {
    await assert.rejects(check(incomplete));
    const partial = { ...policy, profiles: [{ name: 'partial', gpus: observations(ids, incomplete) }] };
    await assert.rejects(signPolicy(partial, tenant.privateKey));
  }
  assert.match((await evaluate(observations(ids, pair))).reason, /firmware combination/);
});

test('a partially applied update requires its own approved profile', async () => {
  const mixed = [{ id: ids[0], firmware: FW_A }, { id: ids[1], firmware: FW_B }];
  assert.match((await evaluate(mixed)).reason, /firmware combination/);
  const permitted = { ...policy, profiles: [...policy.profiles, { name: 'approved-transition', gpus: mixed }] };
  const config2 = await loadSettings(await settingsFor(permitted, tenant, verifier));
  const next = challengeFor(config2.devices.get(policy.deviceId));
  const token = await appraisalFor(next, mixed, verifier.privateKey);
  assert.deepEqual(await appraise(token, config2.verifierKey, next, permitted), { profile: 'approved-transition' });
  const swapped = [{ id: ids[0], firmware: FW_B }, { id: ids[1], firmware: FW_A }];
  const swappedToken = await appraisalFor(next, swapped, verifier.privateKey);
  const swappedDecision = await appraise(swappedToken, config2.verifierKey, next, permitted);
  assert.match(swappedDecision.reason, /firmware combination/);
});

for (const [name, gpus, message] of [
  ['a same-model replacement', observations([ids[0], 'test-spare']), /inventory/],
  ['a missing GPU', observations([ids[0]]), /inventory/],
  ['an extra GPU', observations([...ids, 'test-spare']), /inventory/],
  ['unapproved firmware on the original devices', observations(ids, FW_C), /firmware combination/],
]) {
  test(name + ' requires approval', async () => assert.match((await evaluate(gpus)).reason, message));
}

for (const [name, changes] of [
  ['another job', { jobId: 'another-job' }], ['another tenant', { organizationId: 'another-tenant' }],
  ['another server', { deviceId: 'another-server' }], ['another challenge', { nonce: 'Z'.repeat(43) }],
  ['another policy', { policySha256: '0'.repeat(64) }], ['another purpose', { purpose: 'return-to-service' }],
  ['unsuccessful hardware appraisal', { verdict: 'inconclusive' }],
  ['an expired verdict', () => ({ iat: now() - 40, exp: now() - 1 })],
  ['a verdict issued in the future', () => ({ iat: now() + 20, exp: now() + 40 })],
  ['an overlong verdict', () => ({ iat: now(), exp: now() + 600 })],
]) {
  test('refuses ' + name, async () => {
    await assert.rejects(evaluate(observations(ids), typeof changes === 'function' ? changes() : changes));
  });
}

test('the verifier must sign the correct token type with its pinned key', async () => {
  await assert.rejects(evaluate(observations(ids), {}, tenant.privateKey));
  await assert.rejects(evaluate(observations(ids), {}, verifier.privateKey, 'nawa-gpu-policy+jwt'));
});

test('an empty or duplicate inventory never authorizes a server', async () => {
  await assert.rejects(evaluate([]));
  await assert.rejects(evaluate(observations([ids[0], ids[0]])));
  await assert.rejects(signPolicy(policyFor([ids[0], ids[0]]), tenant.privateKey));
});

test('startup rejects an unsigned or misassigned policy and duplicate enrollment', async () => {
  const entry = config.devices[0];
  await assert.rejects(loadSettings({ ...config, devices: [{ ...entry, signedPolicy: 'unsigned' }] }));
  await assert.rejects(loadSettings({ ...config, devices: [{ ...entry, tenantPublicKey: publicPem(verifier.publicKey) }] }));
  await assert.rejects(loadSettings({ ...config, devices: [{ ...entry, organizationId: 'unrelated-tenant' }] }));
  await assert.rejects(loadSettings({ ...config, devices: [{ ...entry, deviceId: 'unrelated-server' }] }));
  await assert.rejects(loadSettings({ ...config, devices: [entry, entry] }));
});

test('a signed result cannot authorize a policy that expired during collection', async () => {
  const token = await appraisalFor(challenge, observations(ids), verifier.privateKey);
  await assert.rejects(appraise(token, settings.verifierKey, challenge, { ...policy, exp: now() - 1 }), /expired/);
  await assert.rejects(signPolicy({ ...policy, exp: now() - 1 }, tenant.privateKey), /expired/);
});

test('the verifier accepts a public Ed25519 key and a trusted transport', async () => {
  for (const verifierUrl of ['http://verifier.example.test/', 'https://name:password@example.test/']) {
    await assert.rejects(loadSettings({ ...config, verifierUrl }));
  }
  const other = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  await assert.rejects(loadSettings({ ...config, verifierPublicKey: publicPem(other.publicKey) }), /Ed25519/);
});
