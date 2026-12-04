'use strict';

require('reflect-metadata');
const assert = require('node:assert/strict');
const { execFile, execFileSync } = require('node:child_process');
const { createServer } = require('node:http');
const { createRequire } = require('node:module');
const { mkdir, mkdtemp, rm, writeFile } = require('node:fs/promises');
const path = require('node:path');
const { after, before, test } = require('node:test');
const { promisify } = require('node:util');
const { Global, Module, Logger } = require('@nestjs/common');
const { NestFactory } = require('@nestjs/core');
const { PLUGIN_GATE_BUS, getPluginConfigToken, GateRegistrationDeniedError, LifecycleGateRejection } = require('@hydrahost/plugin-sdk');
const { jwtVerify } = require('jose');
const { HostPluginGateBus } = require('../.test-cache/gate.cjs');
const { openOperatorRoot, assertHubCopies } = require('../.test-cache/operator-root.cjs');
const { SHARED_PACKAGES, SHARED_SCOPES } = require('../.test-cache/shared.cjs');
const { fixtureIdentity } = require('./caliptra-fixture.cjs');
const { FW_A, FW_B, FW_C, keyPair, observations, policyFor, settingsFor, appraisalFor } = require('./fixtures.cjs');

const run = promisify(execFile);
const project = path.resolve(__dirname, '..');
const cache = path.join(project, '.test-cache');
const pkg = require('../package.json');
const tenant = keyPair();
const verifier = keyPair();
let work, installed, manifest, ids, original, replacement;

before(async () => {
  Logger.overrideLogger(false);
  work = await mkdtemp(path.join(cache, 'operator-root-'));
  const [tarball] = JSON.parse(execFileSync('npm', ['pack', '--json', '--ignore-scripts', '--pack-destination', work],
    { cwd: project, encoding: 'utf8' }));
  installed = path.join(work, 'node_modules', pkg.name);
  await mkdir(installed, { recursive: true });
  execFileSync('tar', ['-xzf', path.join(work, tarball.filename), '-C', installed, '--strip-components', '1']);
  await writeFile(path.join(work, 'package.json'), JSON.stringify({ dependencies: { [pkg.name]: pkg.version } }));
  const hubRequire = createRequire(__filename);
  const root = openOperatorRoot(work, hubRequire, { names: SHARED_PACKAGES, scopes: SHARED_SCOPES });
  assertHubCopies(root, hubRequire, SHARED_PACKAGES);
  const { discoverPackages } = await import('../.test-cache/discover.mjs');
  const [found] = discoverPackages({
    requireFn: hubRequire, dependencyNames: [], listedPackages: [], logger: { warn: assert.fail }, root,
  });
  assert.equal(found.installedIn, 'operator-root');
  manifest = found.manifest;
  assert.equal(manifest.id, pkg.hydraos.id);
  assert.deepEqual(manifest.allowedGates, ['provision.authorize']);
  const capture = path.join(cache, 'common-test-data/serialized_test_evidence/multi_gpu_hopper.json');
  const result = JSON.parse(execFileSync('python3', ['-B', path.join(installed, 'test/verify_hopper.py'), capture], { encoding: 'utf8' }));
  assert.equal(result.verified_report_signatures, 4);
  assert.equal(result.verified_certificate_paths, 4);
  ids = result.device_identities;
  original = ids.slice(0, 3);
  replacement = [ids[0], ids[3], ids[2]];
});
after(async () => { if (work) await rm(work, { recursive: true, force: true }); });

// Only the verifier and hardware collection are fixtures. The transport, manifests, Nest lifecycle,
// scoped host gate, tenant policy signatures, and signed appraisals exercise the installed package.
async function laboratory(t, policy = policyFor(original)) {
  const requests = [];
  const state = {
    observed: observations(original),
    claims: {},
    async reply(request, response) {
      const jwt = await appraisalFor(request, state.observed, verifier.privateKey, state.claims);
      response.writeHead(200, { 'Content-Type': 'application/jwt' }).end(jwt);
    },
  };
  const server = createServer(async (request, response) => {
    try {
      assert.equal(request.method, 'POST');
      assert.equal(request.url, '/appraise');
      let body = '';
      for await (const part of request) body += part;
      const challenge = JSON.parse(body);
      requests.push(challenge);
      await state.reply(challenge, response);
    } catch {
      response.writeHead(500).end();
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { server.close(resolve); server.closeAllConnections(); }));
  const url = 'http://127.0.0.1:' + server.address().port + '/appraise';
  const settings = await settingsFor(policy, tenant, verifier, url);
  return { settings, state, requests };
}

async function bootstrap(t, settings, grant = true) {
  const bus = new HostPluginGateBus();
  bus.markFailClosed('provision.authorize');
  bus.authorize(manifest.id, grant ? manifest.allowedGates : []);
  const tokens = [
    { provide: PLUGIN_GATE_BUS, useValue: bus.scopedFor(manifest.id) },
    { provide: getPluginConfigToken(manifest.id), useValue: manifest.configSchema.parse(settings) },
  ];
  class HostBindings {}
  Global()(HostBindings);
  Module({ providers: tokens, exports: tokens.map((p) => p.provide) })(HostBindings);
  class Hub {}
  Module({ imports: [HostBindings, await manifest.backendModule()] })(Hub);
  const app = await NestFactory.createApplicationContext(Hub, { logger: false, abortOnError: false });
  t.after(() => app.close());
  return bus;
}

function provision(bus, jobId, fields = {}, hostOptions) {
  return bus.runGate('provision.authorize', { jobId, organizationId: 'test-tenant', deviceId: 'test-server',
    deploymentId: '', customerUserId: 'test-user', internalProvision: false, manualBilling: false,
    fromInvite: false, knownAccount: true, supplierOrganizationId: null, ...fields }, hostOptions);
}

function rejectsGate(pattern) {
  return (error) => error instanceof LifecycleGateRejection && pattern.test(error.reason);
}

test('the packaged plug-in loads in Nest only with its Hydra gate grant', async (t) => {
  const { settings } = await laboratory(t);
  await assert.rejects(bootstrap(t, settings, false), GateRegistrationDeniedError);
  const bus = await bootstrap(t, settings);
  await provision(bus, 'known-good');
});

test('the same three signed GPU identities pass and replacement requires a new signed tenant policy', async (t) => {
  const { settings, state } = await laboratory(t);
  const bus = await bootstrap(t, settings);
  state.observed = observations(original.toReversed());
  await provision(bus, 'before-repair');
  state.observed = observations(replacement);
  await assert.rejects(provision(bus, 'unapproved-repair'), rejectsGate(/inventory/));

  const newPolicy = policyFor(replacement, 2);
  const updated = await settingsFor(newPolicy, tenant, verifier, settings.verifierUrl);
  const nextBus = await bootstrap(t, updated);
  await provision(nextBus, 'approved-repair');
  state.observed = observations(original);
  await assert.rejects(provision(nextBus, 'old-inventory'), rejectsGate(/inventory/));
});

test('the identity in NVIDIA’s archived Rubin report passes only its enrolled GPU policy', async (t) => {
  const fixture = path.join(cache, 'nv-attestation-sdk-cpp/unit-tests/testdata/sample_attestation_data/rubin_evidence.cmw.json');
  const args = ['-B', path.join(installed, 'test/verify_rubin.py'), fixture];
  const { device_identity: identity, archived_nonce: nonce } = JSON.parse((await run('python3', args)).stdout);
  assert.equal(identity, 'NVIDIA:GR100:48B02D668ED505AB');
  const otherChallenge = '00'.repeat(32);
  assert.notEqual(nonce, otherChallenge);
  await assert.rejects(run('python3', [...args, '--challenge', otherChallenge]),
    (error) => error.code === 1 && error.stderr.includes('does not answer the supplied challenge'));

  const references = { vbios: FW_A, driver: FW_B };
  const enrolled = observations([identity], references);
  const policy = { ...policyFor([identity]), profiles: [{ name: 'rubin-lab', gpus: enrolled }] };
  const { settings, state } = await laboratory(t, policy);
  const bus = await bootstrap(t, settings);
  state.observed = enrolled;
  await provision(bus, 'enrolled-rubin');
  state.observed = observations([identity], { vbios: FW_A, driver: FW_C });
  await assert.rejects(provision(bus, 'driver-changed'), rejectsGate(/firmware combination/));
  state.observed = observations([original[0]], references);
  await assert.rejects(provision(bus, 'different-gpu'), rejectsGate(/inventory/));
});

test('an enrolled Caliptra component must match its identity, stage, reference and minimum security version', async (t) => {
  const identity = fixtureIdentity(path.join(cache, 'smoke_testdata'));
  const component = { role: 'accelerator-0', stage: 'fmc', identitySha256: identity, referenceSha256: FW_C };
  const policy = { ...policyFor(original), caliptra: { ...component, minSvn: 3 } };
  const { settings, state } = await laboratory(t, policy);
  const bus = await bootstrap(t, settings);
  await assert.rejects(provision(bus, 'missing-component'), rejectsGate(/Caliptra evidence/));
  for (const [change, reason] of [
    [{ identitySha256: '0'.repeat(64) }, /identity or firmware stage/], [{ role: 'replacement' }, /identity or firmware stage/],
    [{ stage: 'runtime' }, /identity or firmware stage/], [{ referenceSha256: FW_B }, /firmware reference/],
    [{ svn: 2 }, /security version/],
  ]) {
    state.claims = { caliptra: { ...component, svn: 3, ...change } };
    await assert.rejects(provision(bus, 'changed-component'), rejectsGate(reason));
  }
  state.claims = { caliptra: { ...component, svn: 3 } };
  await provision(bus, 'approved-component');
});

test('a complete approved firmware update passes, a partially updated server is vetoed', async (t) => {
  const { settings, state } = await laboratory(t);
  const bus = await bootstrap(t, settings);
  state.observed = observations(original, FW_B);
  await provision(bus, 'firmware-B');
  state.observed[0].firmware = FW_A;
  await assert.rejects(provision(bus, 'mixed'), rejectsGate(/firmware combination/));
});

test('unrelated servers keep their existing behavior and a different tenant cannot use a protected server', async (t) => {
  const { settings, requests } = await laboratory(t);
  const bus = await bootstrap(t, settings);
  await provision(bus, 'unmanaged', { deviceId: 'ordinary-hardware' });
  await assert.rejects(provision(bus, 'missing-server', { deviceId: '' }), rejectsGate(/identify the server/));
  await assert.rejects(provision(bus, 'wrong-tenant', { organizationId: 'other' }), rejectsGate(/different tenant/));
  assert.equal(requests.length, 0);
});

test('Hydra administrative override returns without calling the verifier or obtaining a signed appraisal', async (t) => {
  const { settings, state, requests } = await laboratory(t);
  const bus = await bootstrap(t, settings);
  state.observed = observations(replacement);
  await assert.rejects(provision(bus, 'standard'), rejectsGate(/inventory/));
  const checksBeforeOverride = requests.length;
  await provision(bus, 'operator-override', {}, { override: true, overrideBy: 'lab-operator' });
  assert.equal(requests.length, checksBeforeOverride);
});

test('concurrent retries of the same job each need a fresh appraisal', async (t) => {
  const { settings, requests, state } = await laboratory(t);
  const bus = await bootstrap(t, settings);
  await Promise.all([provision(bus, 'same-job'), provision(bus, 'same-job')]);
  assert.equal(new Set(requests.map((r) => r.nonce)).size, 2);
  const previous = await appraisalFor(requests[0], state.observed, verifier.privateKey);
  state.reply = async (_request, response) => response.writeHead(200, { 'Content-Type': 'application/jwt' }).end(previous);
  await assert.rejects(provision(bus, 'same-job'), rejectsGate(/Fresh signed/));
});

test('missing evidence, invalid signed content, oversized responses and redirects veto a protected job', async (t) => {
  const { settings, state, requests } = await laboratory(t);
  const bus = await bootstrap(t, settings);
  for (const [status, headers, body, reason] of [
    [503, {}, '', /unavailable/], [200, { 'Content-Type': 'application/jwt' }, 'unsigned', /Fresh signed/],
    [200, { 'Content-Type': 'application/jwt' }, 'X'.repeat(130 * 1024), /unavailable/],
    [307, { Location: settings.verifierUrl }, '', /unavailable/],
  ]) {
    state.reply = async (_request, response) => response.writeHead(status, headers).end(body);
    await assert.rejects(provision(bus, 'no-evidence'), rejectsGate(reason));
  }
  assert.equal(requests.length, 4);
});

test('the tenant signing CLI and return-to-service CLI work independently of a new Hydra job', async (t) => {
  const { settings, state, requests } = await laboratory(t);
  const dir = await mkdtemp(path.join(work, 'tenant-'));
  const policyPath = path.join(dir, 'policy.json');
  const keyPath = path.join(dir, 'test-only.pem');
  const settingsPath = path.join(dir, 'settings.json');
  const privatePem = tenant.privateKey.export({ format: 'pem', type: 'pkcs8' });
  await writeFile(keyPath, privatePem, { mode: 0o600 });
  await writeFile(policyPath, JSON.stringify(policyFor(original)));
  const signed = await run(process.execPath, [path.join(installed, 'bin/sign-policy.cjs'), policyPath, keyPath]);
  settings.devices[0].signedPolicy = signed.stdout.trim();
  await writeFile(settingsPath, JSON.stringify(settings));
  const check = (device) => run(process.execPath, [path.join(installed, 'bin/check-return.cjs'), settingsPath,
    'test-tenant', device, 'maintenance-17']);
  const receipt = JSON.parse((await check('test-server')).stdout);
  const { payload } = await jwtVerify(receipt.signedAppraisal, verifier.publicKey, { algorithms: ['EdDSA'] });
  assert.equal(receipt.profile, 'release-A');
  assert.deepEqual(receipt.challenge, requests[0]);
  assert.equal(payload.purpose, 'return-to-service');
  assert.equal(payload.nonce, requests[0].nonce);
  await assert.rejects(check('unknown-server'), /no enrollment/);
  state.observed = observations(replacement);
  await assert.rejects(check('test-server'), /inventory needs tenant approval/);
});

test('the optional hardware test distinguishes an observed replacement from a verifier outage', async (t) => {
  const { settings, state, requests } = await laboratory(t);
  const dir = await mkdtemp(path.join(work, 'hardware-script-'));
  const settingsPath = path.join(dir, 'settings.json');
  await writeFile(settingsPath, JSON.stringify(settings));
  // This is a separate CLI invocation. Node suppresses a nested test runner when it inherits this marker.
  const env = { ...process.env, HYDRA_GPU_TEST_SETTINGS: settingsPath, HYDRA_GPU_TEST_DEVICE: 'test-server' };
  delete env.NODE_TEST_CONTEXT;
  const check = (expected) => run(process.execPath, ['--test', path.join(installed, 'test/hardware.test.cjs')], {
    env: { ...env, HYDRA_GPU_TEST_EXPECT: expected },
  });
  await check('allow');
  assert.equal(requests.length, 2);
  state.observed = observations(replacement);
  await check('inventory');
  assert.equal(requests.length, 3);
  state.reply = async (_request, response) => response.writeHead(503).end();
  await assert.rejects(check('inventory'), (error) => error.code === 1);
  assert.equal(requests.length, 4);
});
