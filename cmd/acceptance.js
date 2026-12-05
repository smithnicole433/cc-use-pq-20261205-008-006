import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const directory = mkdtempSync(join(tmpdir(), 'heat-boundary-'));
const database = join(directory, 'approval.sqlite');
const keys = generateKeyPairSync('ed25519');
const keyFile = join(directory, 'synthetic-key.pem');
writeFileSync(keyFile, keys.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
const slot = Math.floor(Date.now() / 60_000) * 60_000 - 60_000;
const site = 'river-cluster';

function path(source, target, ports, protocol = 'tcp') {
  return { source, target, protocol, ports };
}

const dispatchPath = path('relay', 'desk', [4100, 4102]);
const hardDeny = path('admin', 'relay', [1000, 9999]);
const network = {
  site, version: 1,
  zones: [
    { id: 'relay', networks: ['192.0.2.0/28'] },
    { id: 'desk', networks: ['198.51.100.0/28'] },
    { id: 'admin', networks: ['203.0.113.0/28'] },
  ],
  collectors: [{ id: 'collector', zone: 'relay',
    publicKey: keys.publicKey.export({ format: 'der', type: 'spki' }).toString('base64') }],
  contracts: [
    { id: 'required-uplink', kind: 'required', path: dispatchPath, minimum: 2 },
    { id: 'no-admin-ingress', kind: 'forbidden', path: hardDeny, minimum: 0 },
  ],
};

function policy(id, rules) {
  return { site, version: 1, id, rules };
}

const baseRule = { id: 'dispatch', action: 'allow', path: dispatchPath };
const baseline = policy('baseline', [baseRule]);
const candidate = policy('new-zone-version', [baseRule,
  { id: 'handoff', action: 'allow', path: path('relay', 'desk', [6100, 6101], 'udp') }]);
const denied = policy('unsafe-preview', [
  { id: 'temporary-rule', action: 'allow', path: path('admin', 'relay', [1460, 1470]) },
  baseRule,
]);

function material(filename, doc) {
  const path = join(directory, filename + '.json');
  writeFileSync(path, JSON.stringify(doc));
  return path;
}

function invoke(command, args, error = null) {
  const child = spawnSync(process.execPath, ['cmd/main.js', command, ...args], {
    encoding: 'utf8', timeout: 5000,
  });
  if (error) {
    assert.equal(child.status, 1, child.stderr);
    assert.ok(child.stderr.includes(error), child.stderr);
    return null;
  }
  assert.equal(child.status, 0, child.stderr);
  return JSON.parse(child.stdout);
}

function action(command, args = [], error = null) {
  return invoke(command, ['--database', database, ...args], error);
}

function deposit(state, count) {
  const document = {
    site, version: 1, slot, collector: 'collector', status: state,
    flows: [{ source: '192.0.2.1', target: '198.51.100.2', protocol: 'tcp', port: 4101,
      result: 'passed', count }],
  };
  const signed = invoke('sign', ['--input', material(state, document), '--private-key', keyFile]);
  return action('submit', ['--input', material(state + '-signed', signed)]);
}

try {
  const registered = action('init', [
    '--network', material('network', network), '--baseline', material('baseline', baseline),
  ]);
  action('stage', ['--input', material('unsafe', denied)]);
  const early = action('precheck');
  assert.deepEqual(early.violationsByContract['no-admin-ingress'][0].ports, [1460, 1470]);
  action('stage', ['--input', material('candidate', candidate)]);
  const queryWindow = ['--from', String(slot), '--through', String(slot + 60_000)];
  const partial = deposit('partial', 1);
  const incomplete = action('review', queryWindow);
  assert.deepEqual(incomplete.report.blockers, ['coverage-incomplete', 'mandatory-observation-missing']);
  const final = deposit('complete', 5);
  const provenance = action('observation', ['--collector', 'collector', '--slot', String(slot)]);
  assert.equal(provenance.timeline[0].digest, partial.digest);
  assert.equal(provenance.timeline[1].digest, final.digest);
  assert.equal(provenance.timeline[1].newlyObserved, 4);
  const approval = ['--expects', 'baseline', '--operator', 'operator-rehearsal'];
  action('approval', [...approval, '--digest', incomplete.digest, '--allow-expansion'], 'review_stale');
  const report = action('review', queryWindow);
  assert.deepEqual(report.report.blockers, []);
  assert.deepEqual(report.report.warnings, ['expanded-scope']);
  action('approval', [...approval, '--digest', report.digest], 'expansion_not_acknowledged');
  const verified = action('approval', [...approval, '--digest', report.digest, '--allow-expansion']);
  assert.equal(verified.policy, 'new-zone-version');
  assert.equal(action('approval', [...approval, '--digest', report.digest, '--allow-expansion']).duplicate, true);
  const historical = action('audit', ['--digest', incomplete.digest]);
  assert.equal(historical.consistent, true);
  assert.equal(historical.approval, null);
  const audit = action('audit', ['--digest', report.digest]);
  assert.equal(audit.approval.operator, 'operator-rehearsal');
  const portable = action('pack', ['--digest', report.digest]);
  const verificationArgs = ['--network-digest', registered.networkDigest, '--review-digest', report.digest];
  const verifiedOffline = invoke('verify', [
    '--input', material('offline-proof', portable), ...verificationArgs,
  ]);
  assert.equal(verifiedOffline.coverageComplete, true);
  assert.equal(verifiedOffline.inputCount, 1);
  assert.equal(verifiedOffline.proposed.id, verified.policy);
  const altered = structuredClone(portable);
  altered.window.from -= 60_000;
  invoke('verify', ['--input', material('different-window', altered), ...verificationArgs], 'packet_review');
  const ledger = action('ledger');
  assert.deepEqual(ledger.countedActivity, { initialized: 1, staged: 2, reviewed: 2, activated: 1 });
  const paged = action('history', ['--limit', '3']);
  assert.equal(paged.more, true);
  const subsequent = action('history', ['--after', String(paged.next)]);
  assert.equal(subsequent.events.at(-1).details.review, report.digest);
  const reverse = action('trace', [
    '--source', '198.51.100.2', '--target', '192.0.2.1', '--protocol', 'udp', '--port', '6100',
  ]);
  assert.equal(reverse.active.action, 'deny');
  assert.equal(reverse.active.reason, 'default-deny');
  const trace = action('trace', ['--source', '192.0.2.1', '--target', '198.51.100.2',
    '--protocol', 'udp', '--port', '6100']);
  assert.equal(trace.active.action, 'allow');
  assert.equal(trace.active.rule, 'handoff');
  console.log(JSON.stringify({
    prospectiveForbiddenPorts: early.violationsByContract['no-admin-ingress'][0].ports,
    staleReviewRejected: true, earlierReportReconstructed: historical.consistent,
    approvedReference: verified.policy,
    offlineReviewVerified: verifiedOffline.reviewDigest === report.digest,
    orderedEvents: paged.events.length + subsequent.events.length,
    openingAcknowledged: true, effectiveRule: trace.active.rule, reverseDenied: reverse.active.action === 'deny',
  }, null, 2));
} finally {
  rmSync(directory, { recursive: true, force: true });
}
