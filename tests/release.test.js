import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { signObservation } from '../observe/wire.js';
import { verifyPacket } from '../release/packet.js';
import { boundaryService } from '../release/service.js';
import { BASE_RULE, EXTRA, flow, LOCKED, NOW, observation,
  path, policy, setup, SLOT, WINDOW } from './sample.js';

const EXTRARULE = { id: 'allow-more', action: 'allow', path: EXTRA };

function approve(reference, overrides = {}) {
  return { digest: reference, expectedActive: 'before', operator: 'shift-alpha',
    allowExpansion: false, ...overrides };
}

test('necessary communication blocked by a rule is identified even when no flow used its port', (t) => {
  const y = setup(t);
  const cut = { id: 'partial-deny', action: 'deny', path: path('relay', 'desk', [4003, 4003]) };
  y.service.stage(policy('next', [cut, BASE_RULE]));
  y.record();
  const result = y.service.review(WINDOW);
  assert.deepEqual(result.report.blockers, ['contract-violations']);
  assert.equal(result.report.presence[0].sufficient, true);
  assert.equal(result.report.observed.regressions.length, 0);
  assert.deepEqual(result.report.contracts[0].path.ports, [4003, 4003]);
  assert.equal(result.report.contracts[0].actual.rule, cut.id);
  assert.throws(() => y.service.approve(approve(result.digest)), { code: 'review_blocked' });
  assert.equal(y.service.status().active.id, 'before');
});

test('new rule would block actual baseline traffic outside the fixed contract, so review cannot be applied', (t) => {
  const y = setup(t);
  y.service.stage(policy('broader', [BASE_RULE, EXTRARULE]));
  y.record();
  const one = y.service.review(WINDOW);
  y.service.approve(approve(one.digest, { allowExpansion: true }));
  y.setTime(SLOT + 180_000);
  const next = { from: SLOT + 60_000, through: SLOT + 120_000 };
  y.record({ slot: next.from, flows: [flow(), flow({ protocol: 'udp', port: 4504, count: 2 })] });
  y.service.stage(policy('narrower'));
  const report = y.service.review(next).report;
  assert.deepEqual(report.blockers, ['observed-regressions']);
  const [row] = report.observed.regressions;
  assert.equal(row.active.rule, EXTRARULE.id);
  assert.equal(row.candidate.rule, null);
  assert.equal(row.passed, 2);
  assert.equal(report.change.closed[0].protocol, 'udp');
});

test('a dropped observation can expose a scope expansion but cannot prove essential service presence', (t) => {
  const y = setup(t);
  y.service.stage(policy('next', [BASE_RULE, EXTRARULE]));
  y.record({ flows: [
    flow({ result: 'dropped', count: 10 }),
    flow({ protocol: 'udp', result: 'dropped', port: 4504 }),
    flow({ count: 2 }),
  ] });
  const result = y.service.review(WINDOW);
  assert.deepEqual(result.report.blockers, ['mandatory-observation-missing']);
  assert.deepEqual(result.report.warnings, ['expanded-scope']);
  assert.equal(result.report.presence[0].seen, 2);
  const [changed] = result.report.observed.newlyAllowedPreviouslyDropped;
  assert.equal(changed.candidate.rule, EXTRARULE.id);
  assert.equal(changed.passed, 0);
  assert.equal(changed.dropped, 5);
});

test('observed passes through a forbidden tuple are diagnosed as baseline drift', (t) => {
  const y = setup(t, true);
  y.service.stage(policy('same-rules'));
  y.record({ flows: [flow(), flow({ port: 4999, count: 11 })] });
  const blank = signObservation(observation({ collector: 'desk-observer', flows: [] }), y.other.privateKey);
  y.service.submit(blank);
  const { report } = y.service.review(WINDOW);
  assert.deepEqual(report.blockers, ['active-policy-drift']);
  assert.deepEqual(report.observed.activeDrift.map(({ port, passed }) => [port, passed]), [[4999, 11]]);
  assert.equal(report.coverage.complete, true);
  assert.equal(report.observed.regressions.length, 0);
});

test('filling a partial input invalidates its saved decision but the old review still reconstructs', (t) => {
  const y = setup(t);
  y.service.stage(policy('next'));
  const partial = y.record({ status: 'partial', flows: [flow({ count: 2 })] });
  const old = y.service.review(WINDOW);
  assert.deepEqual(y.service.review(WINDOW), old);
  assert.throws(() => y.service.approve(approve(old.digest)), { code: 'review_blocked' });

  const final = y.record();
  assert.notEqual(final.digest, partial.digest);
  y.reopen();
  assert.throws(() => y.service.approve(approve(old.digest)), { code: 'review_stale' });
  const newer = y.service.review(WINDOW);
  assert.notEqual(newer.digest, old.digest);
  assert.deepEqual(newer.report.blockers, []);
  const historical = y.service.reconstruct(old.digest);
  assert.equal(historical.consistent, true);
  assert.deepEqual(historical.blockers, ['coverage-incomplete', 'mandatory-observation-missing']);
  assert.equal(historical.approval, null);
  const activation = y.service.approve(approve(newer.digest));
  assert.equal(activation.duplicate, false);
  assert.equal(y.service.reconstruct(newer.digest).approval.operator, 'shift-alpha');
  assert.equal(y.service.history(0, 25).events.filter((row) => row.kind === 'activated').length, 1);
  assert.deepEqual(y.service.approve(approve(newer.digest)), { ...activation, duplicate: true });
  assert.throws(() => y.service.approve(approve(newer.digest, { operator: 'other' })), { code: 'approval_conflict' });
  assert.equal(y.service.ledger().countedActivity.reviewed, 2);
});

test('through is bounded by freshness while evidence outside the chosen window cannot stale a review', (t) => {
  const y = setup(t);
  y.service.stage(policy('next'));
  y.record();
  const review = y.service.review(WINDOW);
  const future = { from: SLOT, through: NOW + 60_000 };
  assert.throws(() => y.service.review(future), { code: 'window_open' });
  assert.throws(() => y.service.review({ from: SLOT + 1, through: WINDOW.through }), { code: 'slot_alignment' });
  y.record({ slot: SLOT - 60_000, flows: [] });
  assert.deepEqual(y.service.review(WINDOW), review);
  y.setTime(WINDOW.through + 15 * 60_000 + 1);
  assert.throws(() => y.service.approve(approve(review.digest)), { code: 'window_stale' });
  assert.equal(y.service.reconstruct(review.digest).consistent, true);
  assert.equal(y.service.status().active.id, 'before');
});

test('an approval event and the active policy pointer fail or succeed in one transaction', (t) => {
  const y = setup(t);
  y.service.stage(policy('next', [BASE_RULE, EXTRARULE]));
  y.record();
  const review = y.service.review(WINDOW);
  assert.throws(() => y.service.approve(approve(review.digest)), { code: 'expansion_not_acknowledged' });
  const observer = boundaryService({ database: y.database, clock: y.clock });
  t.after(() => observer.close());
  const local = new DatabaseSync(y.database);
  try {
    local.exec(`CREATE TRIGGER refuse_activation BEFORE INSERT ON events WHEN NEW.kind='activated'
      BEGIN SELECT RAISE(ABORT,'simulated audit store failure'); END;`);
    assert.throws(() => y.service.approve(approve(review.digest, { allowExpansion: true })), /audit store failure/);
    assert.equal(observer.status().active.id, 'before');
    assert.equal(observer.status().candidate.id, 'next');
    assert.equal(observer.reconstruct(review.digest).approval, null);
    local.exec('DROP TRIGGER refuse_activation');
  } finally {
    local.close();
  }
  y.reopen();
  y.service.approve(approve(review.digest, { allowExpansion: true }));
  assert.equal(observer.status().active.id, 'next');
  assert.equal(observer.status().candidate, null);
  assert.equal(observer.ledger().active, 'next');
});

test('later staging cannot borrow a completed review from another candidate or overwrite historical policy', (t) => {
  const y = setup(t);
  const staged = y.service.stage(policy('one'));
  assert.deepEqual(y.service.stage(policy('one')), { ...staged, duplicate: true });
  y.record();
  const first = y.service.review(WINDOW);
  y.service.stage(policy('two'));
  assert.throws(() => y.service.approve(approve(first.digest)), { code: 'candidate_changed' });
  assert.throws(() => y.service.stage(policy('one', [BASE_RULE, EXTRARULE])), { code: 'policy_id_conflict' });
  assert.equal(y.service.stage(policy('one')).staged, false);
  const second = y.service.review(WINDOW);
  assert.throws(() => y.service.approve(approve(second.digest, { expectedActive: 'one' })), { code: 'active_changed' });
  assert.equal(y.service.approve(approve(second.digest)).policy, 'two');
  const page = y.service.history(0, 3);
  assert.equal(page.more, true);
  assert.deepEqual(page.events.map((event) => event.kind), ['initialized', 'staged', 'coverage-recorded']);
  assert.equal(y.service.history(page.next, 25).events.at(-1).kind, 'activated');
});

test('a packet reconstructs decisions offline without trusting its declared anchor or unconfirmed policy', (t) => {
  const y = setup(t);
  y.service.stage(policy('next', [BASE_RULE, EXTRARULE]));
  y.record();
  const review = y.service.review(WINDOW);
  const packet = y.service.pack(review.digest);
  const anchor = { networkDigest: y.registered.networkDigest, reviewDigest: review.digest };
  const result = verifyPacket(packet, anchor);
  assert.equal(result.inputCount, 1);
  assert.equal(result.coverageComplete, true);
  assert.deepEqual(result.findings, { blockers: [], warnings: ['expanded-scope'] });

  const differentSite = structuredClone(packet);
  differentSite.network.site = 'other';
  assert.throws(() => verifyPacket(differentSite, anchor), { code: 'packet_network' });
  const differentRules = structuredClone(packet);
  differentRules.candidate.rules.pop();
  assert.throws(() => verifyPacket(differentRules, anchor), { code: 'packet_review' });
  assert.throws(() => verifyPacket({ ...packet, observations: [] }, anchor), { code: 'packet_review' });
  assert.throws(() => verifyPacket({ ...packet, observations: [...packet.observations, ...packet.observations] },
    anchor), { code: 'packet_duplicate' });
  assert.throws(() => verifyPacket(packet, { ...anchor, reviewDigest: '7'.repeat(64) }), { code: 'packet_anchor' });
  assert.equal(y.service.status().active.id, 'before');
});

test('independent verification rejects signed evidence assigned to an unrelated response window', (t) => {
  const y = setup(t);
  y.service.stage(policy('next', [BASE_RULE]));
  y.record();
  const review = y.service.review(WINDOW);
  const packet = y.service.pack(review.digest);
  const other = y.attest({ slot: SLOT - 60_000 });
  const anchor = { networkDigest: y.registered.networkDigest, reviewDigest: review.digest };
  assert.throws(() => verifyPacket({ ...packet, observations: [other] }, anchor), { code: 'packet_scope' });
  const altered = structuredClone(packet);
  altered.observations[0].document.flows[0].count = 100;
  assert.throws(() => verifyPacket(altered, anchor), { code: 'bad_signature' });
});

test('ledger and review audit detect mismatched stored activation and evidence without repairing history', (t) => {
  const y = setup(t);
  y.service.stage(policy('next'));
  y.record();
  const review = y.service.review(WINDOW);
  y.service.approve(approve(review.digest));
  const direct = new DatabaseSync(y.database);
  try {
    const event = direct.prepare("SELECT * FROM events WHERE kind = 'activated'").get();
    const facts = JSON.parse(event.details);
    facts.previous = 'invalid-baseline';
    direct.prepare('UPDATE events SET details = ? WHERE id = ?').run(JSON.stringify(facts), event.id);
    assert.throws(() => y.service.ledger(), { code: 'event_activation' });
    assert.throws(() => y.service.reconstruct(review.digest), { code: 'approval_integrity' });
    assert.equal(y.service.status().active.id, 'next');
    direct.prepare('UPDATE events SET details = ? WHERE id = ?').run(event.details, event.id);
    direct.prepare('UPDATE observations SET digest = ? WHERE collector = ?').run('b'.repeat(64), 'relay-observer');
    assert.throws(() => y.service.reconstruct(review.digest), { code: 'review_input_missing' });
    assert.equal(y.service.history(0, 30).events.filter((item) => item.kind === 'activated').length, 1);
    assert.ok(direct.prepare('SELECT 1 FROM policies WHERE id=?').get('before'));
  } finally {
    direct.close();
  }
});

test('time and policy approvals validate flags even if all collection facts are valid', (t) => {
  const y = setup(t);
  y.service.stage(policy('next'));
  y.record();
  const result = y.service.review(WINDOW);
  assert.throws(() => y.service.approve(approve(result.digest, { allowExpansion: 'true' })), { code: 'approval' });
  assert.throws(() => y.service.approve(approve(result.digest, { operator: 'operator 1' })), { code: 'identifier' });
  assert.throws(() => y.service.approve(approve('a'.repeat(64))), { code: 'review_missing' });
  assert.equal(y.service.status().candidate.id, 'next');
  assert.equal(y.service.ledger().countedActivity.activated, 0);
  assert.equal(NOW >= WINDOW.through, true);
});
