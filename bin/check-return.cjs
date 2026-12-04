#!/usr/bin/env node
'use strict';

const { readFile } = require('node:fs/promises');
const { loadSettings } = require('../src/policy.cjs');
const { checkGpuLease } = require('../src/check.cjs');

async function main() {
  const [settingsPath, organizationId, deviceId, jobId] = process.argv.slice(2);
  if (process.argv.length !== 6) {
    throw new Error('Usage: hydra-gpu-check-return SETTINGS.json ORGANIZATION_ID DEVICE_ID MAINTENANCE_ID');
  }
  const settings = await loadSettings(JSON.parse(await readFile(settingsPath, 'utf8')));
  const receipt = await checkGpuLease(settings, { organizationId, deviceId, jobId, purpose: 'return-to-service' });
  console.log(JSON.stringify(receipt));
}

main().catch((error) => { console.error(error.message); process.exitCode = 1; });
