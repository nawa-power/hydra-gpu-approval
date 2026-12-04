'use strict';

// Fetch only the sources exercised by the integration test. Cached inputs are rehashed on every run.
const { createHash, randomUUID } = require('node:crypto');
const { mkdir, readFile, rename, rm, writeFile } = require('node:fs/promises');
const path = require('node:path');
const esbuild = require('esbuild');

const cache = path.resolve(__dirname, '../.test-cache');
const hydra = 'https://raw.githubusercontent.com/Hydra-Host/Hydra-OS/0e9ae69ad8809ad8b7f493b9256af9f853744b75';
const nvidia = 'https://raw.githubusercontent.com/NVIDIA/attestation-sdk/11b2bfeb42a1158aa08744603ecb239ccb3d2265';
const caliptra = 'https://raw.githubusercontent.com/chipsalliance/caliptra-sw/ad0c505d0ac33dcbc84d88465463a164d8da04ce/test/tests/caliptra_integration_tests';
const sources = {
  'apps/api/src/plugin-host/host-plugin-gate-bus.ts': '3561fb5e52c7db546a2c5e780f2ace9b2e80277e8f29dea4f25e6a0e9510939c',
  'apps/api/src/common/error-utils.ts': 'ed09dfe2a44af0b4945d57e37811e67570164d0c58b96e6644ea51ba249e608e',
  'packages/utils/src/error.ts': 'ed073799af05f422f661b3f6172c11175dea2e7646791c5469d430c75b2bb5f6',
  'packages/utils/src/type-guards.ts': '8867b5487a54d706b7cde14e07c424e48041dc64b56255286815c51c8919cc94',
  'packages/plugins-config/src/discover.ts': '49a653cdcdf4824d5825897a84f4d9ed9aa1ee042b6b73b6129f35fbe3261afa',
  'packages/plugins-config/src/operator-root.ts': '77e279c51ff8abb57eff355e9c16109564b6d1c9d1c4a29571d7be689b4f6ec4',
  'packages/plugins-config/src/shared.ts': '2d0453c32206eaf3c807d56f0b8eb262939a31e5c5343973439941c600058e5a',
};
const caliptraSamples = {
  'smoke_testdata/idevid_csr_ecc.der': '350d7fa54e849bfe368b603412ee8e24dc4a782ccba3abd71e6f5303d756dc37',
  'smoke_testdata/ldevid_cert_ecc.der': 'cadaaddd8abc73766daa960492fc31001657edd9062e9969992dbf0b9f39c47e',
  'smoke_testdata/fmc_alias_cert_ecc.der': '4b9bbca4eb36482c12e337691b00904a3a5edceb62b0ba5166ac76c38ec3dcdf',
};

async function materialize(base, name, digest) {
  const destination = path.join(cache, name);
  let bytes;
  let downloaded = false;
  try {
    bytes = await readFile(destination);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    const response = await fetch(base + '/' + name, { signal: AbortSignal.timeout(30000) });
    if (!response.ok) throw new Error('Unable to fetch ' + name + ': ' + response.status);
    bytes = Buffer.from(await response.arrayBuffer());
    downloaded = true;
  }
  if (createHash('sha256').update(bytes).digest('hex') !== digest) throw new Error('Unexpected content digest: ' + name);
  if (downloaded) {
    await mkdir(path.dirname(destination), { recursive: true });
    const temporary = destination + '.' + randomUUID();
    try {
      await writeFile(temporary, bytes);
      await rename(temporary, destination);
    } finally {
      await rm(temporary, { force: true });
    }
  }
}

async function main() {
  await Promise.all([
    ...Object.entries(sources).map(([name, digest]) => materialize(hydra, name, digest)),
    ...Object.entries(caliptraSamples).map(([name, digest]) => materialize(caliptra, name, digest)),
    materialize(nvidia, 'common-test-data/serialized_test_evidence/multi_gpu_hopper.json',
      '9cb4a41a9e0bec27923a779325dec8ed9d182a4b7605e429eb884ebed3f4542d'),
    materialize(nvidia, 'nv-attestation-sdk-cpp/unit-tests/testdata/sample_attestation_data/rubin_evidence.cmw.json',
      '3b17d755f64638160a5ce133b3ecbe3840ad7b888d4cdb39c4a543e705d507e2'),
  ]);
  const shared = { absWorkingDir: cache, platform: 'node', bundle: true, logLevel: 'silent' };
  await esbuild.build({
    ...shared, entryPoints: ['apps/api/src/plugin-host/host-plugin-gate-bus.ts'], outfile: 'gate.cjs', format: 'cjs',
    external: ['@hydrahost/plugin-sdk', '@nestjs/common'],
    alias: { '@repo/utils': './packages/utils/src/error.ts' },
    tsconfigRaw: { compilerOptions: { experimentalDecorators: true } },
  });
  await esbuild.build({
    ...shared, entryPoints: ['packages/plugins-config/src/discover.ts'], outfile: 'discover.mjs',
    format: 'esm', packages: 'external',
  });
  await esbuild.build({
    ...shared, entryPoints: ['packages/plugins-config/src/operator-root.ts', 'packages/plugins-config/src/shared.ts'],
    outdir: '.', outExtension: { '.js': '.cjs' }, format: 'cjs',
  });
}

main().catch((error) => { console.error(error.message); process.exitCode = 1; });
