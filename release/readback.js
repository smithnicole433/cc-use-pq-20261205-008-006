import { digest, ensure, objectOf, token } from '../config/values.js';
import { installation } from '../persistence/database.js';
import { ranges } from '../policy/intervals.js';
import { activeNetwork, readPolicy } from './workflow.js';
import { registeredReadbacks, currentOf } from '../observe/readback.js';

function shape({ source, target, protocol }) {
  return `${source}/${target}/${protocol}`;
}

function overlaps(left, right) {
  return shape(left) === shape(right) && left.ports[0] <= right.ports[1] && right.ports[0] <= left.ports[1];
}

function within(face, seat) {
  return shape(face) === shape(seat) && seat.ports[0] <= face.ports[0] && face.ports[1] <= seat.ports[1];
}

function materialLabel({ attachment }) {
  return attachment.kind === 'installation'
      ? { kind: 'installation', policyDigest: attachment.digest, review: null }
      : { kind: 'approval', review: attachment.digest, policyDigest: null };
}

function reference(q, network, row) {
  if (row.attachment.kind === 'installation') {
    ensure(row.attachment.digest === row.policyDigest, 'approval_material',
      'Installation material names another policy digest');
    const event = q.get(`SELECT id, time, details FROM events WHERE kind = 'initialized' AND subject = ?
      ORDER BY id LIMIT 1`, row.policy);
    ensure(event, 'approval_material', 'Installation material has no recorded installation');
    const facts = JSON.parse(event.details);
    ensure(facts.baseline === row.policyDigest && facts.network === network.digest, 'approval_material',
      'Installation material does not match the recorded initial approval');
    return { kind: 'installation', event: event.id, at: event.time };
  }
  const stored = q.get('SELECT digest, report, created FROM reviews WHERE digest = ?', row.attachment.digest);
  ensure(stored, 'approval_material', 'Approval material names no recorded review');
  const report = JSON.parse(stored.report);
  ensure(report.networkDigest === network.digest, 'approval_material', 'Approval material used another network');
  ensure(report.candidate.id === row.policy && report.candidate.digest === row.policyDigest,
    'approval_material', 'Approval material certified a different policy');
  const activated = q.get(`SELECT id FROM events WHERE kind = 'activated' AND subject = ?
    AND json_extract(details, '$.review') = ?`, row.policy, row.attachment.digest);
  return { kind: 'approval', review: stored.digest, at: stored.created, event: activated?.id ?? null };
}

function ordered(q, network, row) {
  const stored = q.get('SELECT digest FROM policies WHERE id = ?', row.policy);
  ensure(stored, 'readback_rules', 'Readback names an unrecorded policy identity');
  ensure(stored.digest === row.policyDigest, 'readback_rules', 'Readback policy digest differs from its record');
  const policy = readPolicy(q, network, row.policy);
  ensure(policy.doc.rules.length === row.rules.length, 'readback_rules',
    'Readback does not list every rule of the policy it claims to apply');
  const seen = new Set();
  for (const entry of row.rules) {
    const position = policy.doc.rules.findIndex(({ id }) => id === entry.id);
    ensure(position >= 0, 'readback_rules', `Readback lists a rule absent from ${row.policy}`);
    ensure(!seen.has(entry.id), 'readback_rules', 'Readback repeats a rule');
    ensure(digest(JSON.stringify(policy.doc.rules[position])) === entry.digest, 'readback_rules',
      `Rule ${entry.id} differs between the readback and the recorded policy`);
    seen.add(entry.id);
  }
  const approved = policy.doc.rules.map(({ id }) => id);
  const observed = row.rules.map(({ id }) => id);
  const first = approved.findIndex((id, position) => id !== observed[position]);
  return {
    policy,
    order: first === -1 ? null : {
      expected: approved, actual: observed, firstDifference: first,
      approved: approved[first], observed: observed[first],
    },
    orderMismatch: first !== -1,
  };
}

function winning(policy, face) {
  return ranges(face, [policy.engine], face.ports[0], face.ports[1])
    .map(({ ports, decisions: [decision] }) => ({ ports, decision }))
    .filter(({ decision }) => decision.rule !== null);
}

function verify(q, network, row) {
  const boundary = network.boundaries.get(row.boundary);
  ensure(boundary, 'readback_integrity', 'Stored readback names an unregistered boundary');
  for (const face of row.faces) {
    ensure(boundary.seats.some((seat) => within(face, seat)), 'readback_integrity',
      'Stored readback covers an unregistered face');
  }
  return ordered(q, network, row);
}

function entry(q, network, row) {
  const check = verify(q, network, row);
  const evidence = reference(q, network, row);
  return {
    boundary: row.boundary, sequence: row.sequence, slot: row.slot, readAt: row.registeredAt,
    sequenceId: row.id, late: row.late, applies: row.late ? 'historical' : 'current',
    policy: row.policy, policyDigest: row.policyDigest, material: materialLabel(row),
    reference: evidence, order: check.order,
    rules: row.rules.map(({ id, digest: ruleDigest }) => ({ id, digest: ruleDigest })),
    faces: row.faces.map((face) => ({ ...face, ports: [...face.ports] })),
    note: row.note ?? null,
  };
}

export function request(input) {
  objectOf(input, ['contract'], ['boundary'], 'readback lookup');
  return {
    contract: token(input.contract, 'contract'),
    boundary: input.boundary === undefined || input.boundary === null ? null : token(input.boundary, 'boundary'),
  };
}

export function evaluation(q, input) {
  const query = request(input);
  const state = installation(q);
  const network = activeNetwork(state);
  const contract = network.document.contracts.find(({ id }) => id === query.contract);
  ensure(contract, 'unknown_contract', 'No such network contract');
  ensure(query.boundary === null || network.boundaries.has(query.boundary), 'unknown_boundary',
    'No such registered boundary');
  const scope = contract.path;
  const relevant = network.document.boundaries.filter(({ id }) =>
    (query.boundary === null || id === query.boundary) && network.boundaries.get(id).seats.some((seat) =>
      overlaps(scope, seat)));
  ensure(relevant.length, 'readback_boundary', 'No registered boundary carries a seat for this obligation');
  const rows = registeredReadbacks(q, network);
  const covering = rows.filter((row) => {
    const boundary = relevant.find(({ id }) => id === row.boundary);
    return boundary && row.faces.some((face) => overlaps(scope, face));
  });
  const participants = relevant.map((boundary) => {
    const history = covering.filter((row) => row.boundary === boundary.id).map((row) => entry(q, network, row));
    const current = currentOf(covering.filter((row) => row.boundary === boundary.id));
    return {
      boundary: boundary.id, seats: boundary.seats,
      current: current ? history.find((item) => item.sequenceId === current.id) : null,
      history,
    };
  });
  return { contract, scope, participants, network };
}

function decideInOrder(rules, face) {
  const result = [];
  let cursor = 1;
  const pivots = new Set([face.ports[0], face.ports[1] + 1]);
  for (const rule of rules) {
    if (rule.path.source === face.source && rule.path.target === face.target &&
      rule.path.protocol === face.protocol) {
      pivots.add(Math.max(face.ports[0], rule.path.ports[0]));
      pivots.add(Math.min(face.ports[1] + 1, rule.path.ports[1] + 1));
    }
  }
  const bounds = [...pivots].sort((left, right) => left - right);
  for (let i = 0; i < bounds.length - 1; i++) {
    const start = bounds[i];
    const winner = rules.find((rule) => rule.path.source === face.source && rule.path.target === face.target &&
      rule.path.protocol === face.protocol && rule.path.ports[0] <= start && start <= rule.path.ports[1]) ?? null;
    result.push({ ports: [start, bounds[i + 1] - 1], decision: winner && { action: winner.action, rule: winner.id } });
  }
  return result;
}

function actorFor(participant, active) {
  const current = participant.current;
  const empty = { boundary: participant.boundary, state: 'unread', policy: null, order: null, unknown: true };
  if (!current) {
    return empty;
  }
  if (!current.applies) {
    return { ...empty, policy: current.policy };
  }
  if (current.policyDigest !== active.digest) {
    return { boundary: participant.boundary, state: 'not-current', policy: current.policy,
      policyDigest: current.policyDigest, active: active.doc.id, unknown: false };
  }
  const orderedRules = current.rules.map(({ id }) => current.policyDoc.doc.rules.find((rule) => rule.id === id));
  const portions = current.faces.map((face) => ({
    face: { ...face, ports: [...face.ports] },
    decision: current.order
      ? decideInOrder(orderedRules, face)
      : ranges(face, [active.engine], face.ports[0], face.ports[1])
        .map(({ ports, decisions: [decision] }) => ({ ports, decision: decision.rule === null ? null : decision })),
  }));
  return {
    boundary: participant.boundary, state: current.order ? 'misordered' : 'read', policy: current.policy,
    policyDigest: current.policyDigest, order: current.order, sequence: current.sequence, slot: current.slot,
    readAt: current.readAt, late: current.late, material: current.material, reference: current.reference,
    portions, unknown: false,
  };
}

export function evaluate(q, input) {
  return q.read(() => {
    const { contract, scope, participants, network } = evaluation(q, input);
    const state = installation(q);
    const active = readPolicy(q, network, state.active);
    const actors = participants.map((participant) => actorFor(participant, active));
    const expected = contract.kind === 'required' ? 'allow' : 'deny';
    const approval = (() => {
      const row = q.get('SELECT report, digest FROM reviews WHERE digest = ?', state.active);
      return row ? { review: row.digest } : null;
    })();
    const requiredPorts = ranges(scope, [active.engine], scope.ports[0], scope.ports[1])
      .filter(({ decisions: [decision] }) => decision.action === expected)
      .map(({ ports }) => [...ports]);
    const blocked = [];
    for (const actor of actors.filter(({ state: mode }) => mode === 'read')) {
      for (const portion of actor.portions) {
        for (const slice of portion.decision) {
          const action = slice.decision?.action ?? 'deny';
          if (action !== expected) {
            blocked.push({ boundary: actor.boundary, ports: slice.ports, action,
              rule: slice.decision?.rule ?? null });
          }
        }
      }
    }
    const paths = [];
    for (const actor of actors.filter(({ state: mode }) => mode === 'read')) {
      for (const portion of actor.portions) {
        for (const slice of portion.decision) {
          if (slice.decision && (slice.decision.action === 'allow') === (expected === 'allow')) {
            paths.push({
              boundary: actor.boundary, sequence: actor.sequence, slot: actor.slot, readAt: actor.readAt,
              policy: actor.policy, policyDigest: actor.policyDigest, material: actor.material,
              reference: actor.reference, face: { ...portion.face, ports: [...slice.ports] },
              rule: slice.decision.rule, action: slice.decision.action,
            });
          }
        }
      }
    }
    const unknown = actors.filter(({ unknown: flag }) => flag);
    const disagree = actors.filter(({ state: mode }) => mode === 'not-current' || mode === 'reordered');
    const sufficient = unknown.length === 0 && disagree.length === 0 && blocked.length === 0;
    const status = sufficient ? 'proven'
      : disagree.length ? 'needs-recovery' : unknown.length ? 'unknown' : 'blocked';
    return {
      contract: contract.id, kind: contract.kind, path: scope, minimum: contract.minimum,
      active: { id: active.doc.id, digest: active.digest }, approval,
      boundaries: actors,
      applies: { ports: requiredPorts, blocked, paths, sufficient, status },
      independent: {
        contract: contract.id, kind: contract.kind, path: scope, minimum: contract.minimum,
        activeRule: ranges(scope, [active.engine], scope.ports[0], scope.ports[1])
          .filter(({ decisions: [decision] }) => (decision.action === 'allow') === (expected === 'allow'))
          .reduce((total, { ports }) => total + ports[1] - ports[0] + 1, 0),
      },
      unknown: unknown.map(({ boundary }) => boundary),
      recovery: disagree.map((actor) => ({ boundary: actor.boundary, reason: actor.state, policy: actor.policy,
        order: actor.order ?? null })),
      latestRead: actors.reduce((newest, actor) => Math.max(newest, actor.readAt ?? 0), 0) || null,
    };
  });
}

export { entry, ordered, reference, materialLabel };
