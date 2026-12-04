'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { X509Certificate, createHash, createPublicKey } = require('node:crypto');
const { readFileSync } = require('node:fs');
const path = require('node:path');

// Return the stable public identity from Caliptra's archived ECC test chain.
// Manufacturer endorsement and fresh runtime measurements need live OEM collateral.
function fixtureIdentity(directory) {
  const csr = path.join(directory, 'idevid_csr_ecc.der');
  const checked = spawnSync('openssl', ['req', '-inform', 'DER', '-in', csr, '-verify', '-pubkey', '-noout'],
    { encoding: 'utf8' });
  assert.equal(checked.status, 0, checked.stderr);
  assert.match(checked.stderr + checked.stdout, /self-signature verify OK/i);
  const idevid = createPublicKey(checked.stdout);
  const local = new X509Certificate(readFileSync(path.join(directory, 'ldevid_cert_ecc.der')));
  const firmware = new X509Certificate(readFileSync(path.join(directory, 'fmc_alias_cert_ecc.der')));
  assert.ok(local.verify(idevid), 'The initial identity must sign the local device certificate');
  assert.ok(firmware.checkIssued(local) && firmware.verify(local.publicKey), 'The local identity must sign the FMC alias');
  return createHash('sha256').update(idevid.export({ type: 'spki', format: 'der' })).digest('hex');
}

module.exports = { fixtureIdentity };
