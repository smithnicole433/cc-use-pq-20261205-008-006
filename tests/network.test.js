import assert from 'node:assert/strict';
import test from 'node:test';
import { cidr, loadNetwork, locate } from '../config/network.js';
import { contractViolations, changesBetween, ranges, ruleReachability } from '../policy/intervals.js';
import { loadPolicy } from '../policy/rules.js';
import { BASE_RULE, CONTROL, EXTRA, keys, LOCKED, network, OFFICE, path,
  policy, PRIMARY, setup, UPLINK } from './sample.js';

test('separate zone prefixes are canonical, deterministic and use true interval membership', () => {
  const base = network(keys());
  const first = loadNetwork(base);
  const alternate = structuredClone(base);
  alternate.zones.reverse();
  alternate.contracts.reverse();
  const second = loadNetwork(alternate);
  assert.equal(first.digest, second.digest);
  assert.equal(locate(first, PRIMARY), 'relay');
  assert.equal(locate(first, '192.0.2.63'), 'relay');
  assert.equal(locate(first, '192.0.2.64'), null);
  assert.equal(locate(first, '192.0.2.128'), 'relay');
  assert.equal(locate(first, '192.0.2.191'), 'relay');
  assert.equal(locate(first, '192.0.2.192'), null);
  assert.equal(locate(first, CONTROL), 'desk');
  assert.equal(locate(first, OFFICE), 'admin');
  assert.throws(() => locate(first, '0192.0.2.1'), { code: 'ipv4' });
  assert.throws(() => cidr('192.0.2.7/29'), { code: 'cidr_boundary' });
  assert.throws(() => cidr('192.0.2.0/0'), { code: 'integer' });
});

test('network rejects overlaps, conflicting obligations and reused collector material', () => {
  const signing = keys();
  for (const [change, error] of [
    [(raw) => raw.zones[1].networks.push('192.0.2.16/28'), 'network_overlap'],
    [(raw) => raw.collectors.push({ id: 'other', zone: 'desk', publicKey: signing.encoded }), 'duplicate'],
    [(raw) => { raw.collectors[0].zone = 'desk'; }, 'contract_source'],
    [(raw) => raw.contracts.push({ id: 'bad', kind: 'forbidden', path: UPLINK, minimum: 0 }), 'contract_conflict'],
    [(raw) => { raw.contracts[0].path = path('relay', 'elsewhere', [1, 2]); }, 'path_zones'],
    [(raw) => { raw.collectors[0].publicKey = Buffer.alloc(44).toString('base64'); }, 'collector_key'],
  ]) {
    const raw = network(signing);
    change(raw);
    assert.throws(() => loadNetwork(raw), { code: error });
  }
});

test('policy uses first match and distinguishes direction, protocol, port and zone', () => {
  const config = loadNetwork(network(keys()));
  const narrow = { id: 'cut-a-port', action: 'deny', path: { ...UPLINK, ports: [4001, 4001] } };
  const plan = loadPolicy(policy('comparison', [narrow, BASE_RULE]), config);
  const decide = (port, changes = {}) => plan.engine.decide({ ...UPLINK, port, ...changes });
  assert.deepEqual(decide(4001), { action: 'deny', rule: 'cut-a-port', reason: 'matched' });
  assert.equal(decide(4000).rule, BASE_RULE.id);
  assert.equal(decide(4002).rule, BASE_RULE.id);
  assert.equal(decide(4004).reason, 'default-deny');
  assert.equal(decide(4000, { source: 'desk', target: 'relay' }).action, 'deny');
  assert.equal(decide(4000, { protocol: 'udp' }).action, 'deny');
  assert.equal(decide(4000, { target: null }).reason, 'out-of-scope');
  assert.equal(decide(4000, { source: 'desk', target: 'desk' }).reason, 'out-of-scope');
  assert.throws(() => loadPolicy(policy('bad', [BASE_RULE, BASE_RULE]), config), { code: 'duplicate' });
});

test('candidate checks unseen ports across complete obligation intervals', () => {
  const config = loadNetwork(network(keys()));
  const before = loadPolicy(policy(), config);
  const cut = { id: 'cut', action: 'deny', path: { ...UPLINK, ports: [4002, 4003] } };
  const leak = { id: 'late', action: 'allow', path: { ...LOCKED, ports: [5499, 5500] } };
  const next = loadPolicy(policy('next', [cut, BASE_RULE, leak]), config);
  const blocked = contractViolations(config, next.engine);
  assert.deepEqual(blocked.map(({ contract, path }) => [contract, path.ports]),
    [['needed', [4002, 4003]], ['never', [5499, 5500]]]);
  const { opened, closed } = changesBetween(config, before.engine, next.engine);
  assert.equal(opened[0].candidateRule, 'late');
  assert.deepEqual(closed[0].ports, [4002, 4003]);
  const segments = ranges(UPLINK, [before.engine, next.engine], 4000, 4010);
  for (let port = 4000; port <= 4010; port++) {
    const at = segments.find(({ ports }) => ports[0] <= port && ports[1] >= port);
    assert.equal(at.decisions[1].rule, next.engine.decide({ ...UPLINK, port }).rule);
  }
  assert.deepEqual(contractViolations(config, before.engine), []);
});

test('operator can explain partial and total shadow without differences in live decisions', (t) => {
  const yard = setup(t);
  const denyExtra = { id: 'stop-part', action: 'deny', path: { ...EXTRA, ports: [4501, 4504] } };
  const allowExtra = { id: 'allow-other', action: 'allow', path: EXTRA };
  const shadow = { id: 'last', action: 'allow', path: { ...EXTRA, ports: [4502, 4503] } };
  const candidate = policy('next', [BASE_RULE, denyExtra, allowExtra, shadow]);
  yard.service.stage(candidate);
  const check = yard.service.precheck();
  assert.equal(check.obligationsSatisfied, true);
  assert.equal(check.opened[0].ports, 7);
  const including = check.ruleReachability.find(({ id }) => id === 'allow-other');
  assert.equal(including.status, 'partly-shadowed');
  assert.deepEqual(including.effective, [[4500, 4500], [4505, 4510]]);
  assert.deepEqual(including.shadowed.map((entry) => entry.winner.rule), ['stop-part']);
  assert.equal(yard.service.precheck('last').ruleReachability[0].status, 'shadowed');
  assert.throws(() => yard.service.precheck('unknown'), { code: 'rule_missing' });
  const manual = yard.service.explain({ source: PRIMARY, target: CONTROL, protocol: 'udp', port: 4502 });
  assert.equal(manual.active.reason, 'default-deny');
  assert.deepEqual(manual.candidate.matches.map((rule) => rule.id), ['stop-part', 'allow-other', 'last']);
  assert.equal(manual.candidate.rule, 'stop-part');
  assert.equal(yard.service.status().active.id, 'before');
});

test('misconfigured baseline cannot initialize a database or create initial event', (t) => {
  const valid = setup(t);
  const invalid = policy('illegal', [BASE_RULE, { id: 'forbidden', action: 'allow', path: LOCKED }]);
  assert.throws(() => valid.service.install(valid.rawNetwork, invalid), { code: 'baseline_contract' });
  assert.equal(valid.service.history(0, 5).events.length, 1);
  const ranked = loadPolicy(policy(), loadNetwork(valid.rawNetwork));
  assert.equal(ruleReachability(ranked)[0].status, 'effective');
});
