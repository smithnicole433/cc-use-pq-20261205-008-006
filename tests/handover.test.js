import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { digest } from '../config/values.js';
import { BASE_RULE, EXTRA, flow, path, policy, setup, SLOT, WINDOW } from './sample.js';

function select(port = null, protocol = 'tcp') {
  return { source: 'relay', target: 'desk', protocol, port };
}

test('bootstrap handover requires opt-in, does not include observations, and is stable on reopening', (t) => {
  const y = setup(t);
  assert.throws(() => y.service.handover('before'), { code: 'handover_bootstrap' });
  const exported = y.service.handover('before', true);
  assert.equal(exported.handover.decision.basis, 'trusted-installation');
  assert.equal(exported.handover.decision.review, null);
  assert.equal(exported.handover.decision.event, 1);
  assert.equal(exported.handover.policy.id, 'before');
  assert.equal(exported.handover.boundaries.length, 3);
  assert.equal(exported.handover.networkDigest, y.registered.networkDigest);
  assert.equal(exported.digest, digest(JSON.stringify(exported.handover)));
  assert.equal(JSON.stringify(exported).includes('publicKey'), false);
  assert.equal(JSON.stringify(exported).includes('observations'), false);
  y.reopen();
  assert.deepEqual(y.service.handover('before', true), exported);
});

test('approved handover pins the actual review and rejects a stale reference or pending candidate', (t) => {
  const y = setup(t);
  const base = y.service.handover('before', true);
  y.service.stage(policy('stage-one'));
  assert.throws(() => y.service.handover('stage-one'), { code: 'active_changed' });
  y.record();
  const reviewed = y.service.review(WINDOW);
  y.service.approve({ expectedActive: 'before', digest: reviewed.digest, operator: 'shift', allowExpansion: false });
  assert.throws(() => y.service.handover('before', true), { code: 'active_changed' });
  const current = y.service.handover('stage-one');
  assert.equal(current.handover.decision.basis, 'review');
  assert.equal(current.handover.decision.operator, 'shift');
  assert.notEqual(current.digest, base.digest);
  assert.equal(current.handover.decision.review, reviewed.digest);
  assert.equal(current.handover.policy.id, 'stage-one');
  y.service.stage(policy('not-confirmed'));
  assert.deepEqual(y.service.handover('stage-one'), current);
  const raw = new DatabaseSync(y.database);
  try {
    raw.prepare("UPDATE events SET details = ? WHERE kind = 'activated'").run(JSON.stringify({
      previous: 'before', review: 'b'.repeat(64), operator: 'shift', allowExpansion: false,
    }));
    assert.throws(() => y.service.handover('stage-one'), { code: 'review_missing' });
  } finally {
    raw.close();
  }
});

test('saved review range detail does not recompute with the currently staged policy', (t) => {
  const y = setup(t);
  const denied = { id: 'stop-inner', action: 'deny', path: path('relay', 'desk', [4001, 4002]) };
  y.service.stage(policy('stop', [denied, BASE_RULE]));
  y.record({ flows: [flow(), flow({ port: 4000, count: 2 })] });
  const reviewed = y.service.review(WINDOW);
  const capture = y.service.slice(reviewed.digest, select());
  assert.deepEqual(capture.policy.portions.map(({ ports }) => ports),
    [[1, 3999], [4000, 4000], [4001, 4002], [4003, 4003], [4004, 65535]]);
  assert.equal(capture.findings.regressions[0].candidate.rule, 'stop-inner');
  assert.equal(capture.findings.violations[0].contract, 'needed');
  assert.deepEqual(y.service.slice(reviewed.digest, select(4000)).findings.regressions, []);
  assert.equal(y.service.slice(reviewed.digest, select(4002)).findings.violations[0].actual.rule, 'stop-inner');
  y.service.stage(policy('allow-new', [BASE_RULE, { id: 'extra', action: 'allow', path: EXTRA }]));
  assert.deepEqual(y.service.slice(reviewed.digest, select()), capture);
  assert.deepEqual(y.service.slice(reviewed.digest, select(4500, 'udp')).findings, {
    violations: [], regressions: [], priorDrift: [], expandedScope: [],
  });
  assert.throws(() => y.service.slice(reviewed.digest, { ...select(), target: 'unknown' }), { code: 'path_zones' });
});

test('a missing required observation is not cleared merely because an adjacent minute is complete', (t) => {
  const y = setup(t, true);
  y.service.stage(policy('next'));
  y.record({ slot: SLOT - 60_000 });
  y.record({ flows: [] });
  const draft = y.service.review(WINDOW).report;
  assert.deepEqual(draft.blockers, ['coverage-incomplete', 'mandatory-observation-missing']);
  assert.equal(draft.presence[0].seen, 0);
  assert.equal(draft.inputs.length, 1);
  assert.equal(draft.inputs[0].slot, SLOT);
  assert.equal(y.service.inventory(WINDOW).collectors[0].missing[0], SLOT);
});
