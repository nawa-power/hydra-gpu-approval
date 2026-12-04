#!/usr/bin/env node
'use strict';

const { readFile } = require('node:fs/promises');
const { createPrivateKey } = require('node:crypto');
const { signPolicy } = require('../src/policy.cjs');

async function main() {
  const [policyPath, keyPath] = process.argv.slice(2);
  if (process.argv.length !== 4) throw new Error('Usage: hydra-gpu-sign-policy POLICY.json TENANT-PRIVATE.pem');
  const policy = JSON.parse(await readFile(policyPath, 'utf8'));
  const key = createPrivateKey(await readFile(keyPath));
  console.log(await signPolicy(policy, key));
}

main().catch((error) => { console.error(error.message); process.exitCode = 1; });
