'use strict';

const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { readFile } = require('node:fs/promises');
const { test } = require('node:test');
const { checkGpuLease, ApprovalRefusal } = require('../src/check.cjs');
const { loadSettings } = require('../src/policy.cjs');

const refusalReasons = {
  inventory: 'GPU inventory needs tenant approval',
  'gpu-firmware': 'Active GPU firmware combination needs tenant approval',
  'caliptra-missing': 'Caliptra evidence is required for this server',
  'caliptra-identity': 'Caliptra component identity or firmware stage needs tenant approval',
  'caliptra-firmware': 'Caliptra firmware reference or security version needs tenant approval',
};

// Explicit opt-in suite. A verifier outage must never count as a demonstrated hardware rejection.
test('check an enrolled server through the configured hardware verifier', async () => {
  const settingsPath = process.env.HYDRA_GPU_TEST_SETTINGS;
  const deviceId = process.env.HYDRA_GPU_TEST_DEVICE;
  const expected = process.env.HYDRA_GPU_TEST_EXPECT;
  assert.ok(settingsPath && deviceId, 'Set HYDRA_GPU_TEST_SETTINGS and HYDRA_GPU_TEST_DEVICE for the enrolled test server');
  assert.ok(expected === 'allow' || Object.hasOwn(refusalReasons, expected),
    'Set HYDRA_GPU_TEST_EXPECT to allow, inventory, gpu-firmware, caliptra-missing, caliptra-identity or caliptra-firmware');

  const settings = await loadSettings(JSON.parse(await readFile(settingsPath, 'utf8')));
  const enrollment = settings.devices.get(deviceId);
  assert.ok(enrollment, 'The requested server must be present in the signed settings');
  const request = { organizationId: enrollment.policy.organizationId, deviceId, jobId: randomUUID(), purpose: 'return-to-service' };
  if (expected !== 'allow') {
    await assert.rejects(checkGpuLease(settings, request), (error) =>
      error instanceof ApprovalRefusal && error.message === refusalReasons[expected]);
    return;
  }
  const first = await checkGpuLease(settings, request);
  const second = await checkGpuLease(settings, request);
  assert.notEqual(first.challenge.nonce, second.challenge.nonce);
  assert.notEqual(first.signedAppraisal, second.signedAppraisal);
  assert.equal(first.challenge.policySha256, enrollment.policySha256);
  assert.equal(second.challenge.policySha256, enrollment.policySha256);
});
