import assert from 'node:assert/strict';
import test from 'node:test';
import { loadNetwork } from '../config/network.js';
import { signObservation, verifyObservation } from '../observe/wire.js';
import { CONTROL, flow, keys, NOW, observation, OFFICE, policy, PRIMARY, setup, SLOT, WINDOW } from './sample.js';

test('a signature binds collection scope, timing and normalized content', (t) => {
  const y = setup(t, true);
  const good = y.attest({ flows: [flow(), flow({ result: 'dropped', port: 4444 })] });
  const equivalent = y.attest({ flows: [...good.document.flows].reverse() });
  assert.deepEqual(good, equivalent);
  const normalized = verifyObservation(loadNetwork(y.rawNetwork), good);
  assert.ok(normalized.flows.every(({ sourceZone, targetZone }) => sourceZone === 'relay' && targetZone === 'desk'));
  assert.equal(normalized.digest.length, 64);
  assert.throws(() => y.service.submit({ ...good, document: {
    ...good.document, flows: [flow({ count: 42 }), good.document.flows[1]],
  } }), { code: 'bad_signature' });
  assert.throws(() => y.service.submit(y.attest({ site: 'other' })), { code: 'wrong_site' });
  assert.throws(() => y.service.submit(signObservation(observation(), keys().privateKey)),
    { code: 'bad_signature' });
  assert.throws(() => y.service.submit(y.attest({ collector: 'unregistered' })), { code: 'unknown_collector' });
  assert.throws(() => y.service.submit(y.attest({ flows: [flow({ source: OFFICE })] })),
    { code: 'collector_scope' });
  assert.throws(() => y.attest({ flows: [flow(), flow()] }), { code: 'duplicate' });
  assert.throws(() => y.attest({ slot: SLOT + 1 }), { code: 'slot_alignment' });
  assert.throws(() => y.service.submit(y.attest({ slot: NOW })), { code: 'open_slot' });
  assert.deepEqual(y.service.inventory(WINDOW).attestations, []);
});

test('partial evidence may become complete without retracting counts; exact retries are stable', (t) => {
  const y = setup(t);
  const partial = y.attest({ status: 'partial', flows: [flow({ count: 2 })] });
  const initial = y.service.submit(partial);
  assert.equal(initial.revision, 1);
  assert.equal(y.service.submit(partial).duplicate, true);
  assert.throws(() => y.record({ status: 'partial', flows: [flow({ count: 3 })] }), { code: 'slot_final' });
  assert.throws(() => y.record({ flows: [flow({ count: 1 })] }), { code: 'erased_observation' });
  assert.throws(() => y.record({ flows: [] }), { code: 'erased_observation' });
  assert.equal(y.service.observation('relay-observer', SLOT).state, 'partial');

  const completed = y.attest({ flows: [flow({ count: 4 }), flow({ port: 9999, result: 'dropped', count: 6 })] });
  const final = y.service.submit(completed);
  assert.equal(final.revision, 2);
  assert.notEqual(initial.digest, final.digest);
  assert.throws(() => y.record(), { code: 'slot_final' });
  const replay = y.service.submit(partial);
  assert.deepEqual(replay, { ...initial, duplicate: true });
  assert.equal(y.service.submit(completed).duplicate, true);
  const timeline = y.service.observation('relay-observer', SLOT).timeline;
  assert.equal(timeline.length, 2);
  assert.equal(timeline[0].newlyObserved, 2);
  assert.equal(timeline[1].newlyObserved, 8);
  assert.deepEqual(timeline[1].totals, { passed: 4, dropped: 6, unattributed: 0 });
});

test('missing, partial and legitimately empty coverage remain distinct per collector', (t) => {
  const y = setup(t, true);
  const two = { from: SLOT - 60_000, through: WINDOW.through };
  y.record({ status: 'partial' });
  y.record({ slot: two.from, flows: [] });
  const desk = signObservation(observation({ collector: 'desk-observer', flows: [] }), y.other.privateKey);
  y.service.submit(desk);
  const result = y.service.inventory(two);
  const [deskState, relayState] = result.collectors;
  assert.deepEqual(deskState, { id: 'desk-observer', zone: 'desk', complete: 1, partial: [], missing: [two.from] });
  assert.deepEqual(relayState, { id: 'relay-observer', zone: 'relay', complete: 1, partial: [SLOT], missing: [] });
  assert.equal(result.complete, false);
  assert.equal(result.attestations.length, 3);
  const selected = y.service.inventory(two, 'desk-observer');
  assert.equal(selected.attestations[0].flowGroups, 0);
  assert.equal(selected.attestations[0].status, 'complete');
  assert.deepEqual(y.service.observation('desk-observer', two.from),
    { collector: 'desk-observer', zone: 'desk', slot: two.from, state: 'missing', timeline: [] });
});

test('uncategorized and same-zone activity is disclosed only as aggregate outside-path volume', (t) => {
  const y = setup(t);
  y.service.stage(policy('next'));
  y.record({ flows: [
    flow(), flow({ target: '192.0.2.2', count: 4 }),
    flow({ target: '203.0.113.250', count: 8 }),
    flow({ source: PRIMARY, target: CONTROL, port: 8190, count: 1, result: 'dropped' }),
  ] });
  const result = y.service.review(WINDOW).report;
  assert.equal(result.observed.outsideDeclaredZonesOrInternal, 12);
  assert.equal(result.observed.distinctPaths, 2);
  assert.equal(result.coverage.complete, true);
  assert.deepEqual(result.blockers, []);
  assert.equal(JSON.stringify(result).includes('203.0.113.250'), false);
  assert.equal(y.service.observation('relay-observer', SLOT).timeline[0].totals.unattributed, 12);
});

test('a bad clock does not let late observation rewrite event order', (t) => {
  const y = setup(t);
  y.service.stage(policy('next'));
  y.setTime(NOW - 1);
  assert.throws(() => y.record(), { code: 'event_clock' });
  assert.deepEqual(y.service.inventory(WINDOW).attestations, []);
  assert.equal(y.service.ledger().consistent, true);
});
