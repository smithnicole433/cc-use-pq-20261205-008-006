import { PROTOCOLS } from '../config/network.js';
import { array, digest, ensure, hex, integer, MAX_PORT, MAX_TIME, object, objectOf, oneOf, token } from '../config/values.js';
import { appendEvent } from '../persistence/database.js';

const ADMISSIONS = ['initial', 'late'];
const MAX_RULES = 64;
const MAX_FACES = 32;

function facePorts(raw) {
  array(raw, 2, 2, 'face ports');
  const first = integer(raw[0], 1, MAX_PORT, 'face first port');
  return [first, integer(raw[1], first, MAX_PORT, 'face last port')];
}

function face(raw) {
  object(raw, ['source', 'target', 'protocol', 'ports'], 'connection face');
  return {
    source: token(raw.source, 'face source'),
    target: token(raw.target, 'face target'),
    protocol: oneOf(raw.protocol, PROTOCOLS, 'face protocol'),
    ports: facePorts(raw.ports),
  };
}

function rule(raw) {
  object(raw, ['id', 'digest'], 'read back rule');
  return { id: token(raw.id, 'rule id'), digest: hex(raw.digest, 'rule digest') };
}

function material(raw) {
  objectOf(raw, ['kind'], ['digest', 'review'], 'approval material reference');
  const kind = oneOf(raw.kind, ['installation', 'approval'], 'approval material kind');
  if (kind === 'installation') {
    ensure(raw.review === undefined && raw.digest !== undefined, 'approval_material',
      'Installation material carries its policy digest and no review');
    return { kind, digest: hex(raw.digest, 'installation policy digest'), review: null };
  }
  ensure(raw.digest === undefined && raw.review !== undefined, 'approval_material',
    'Approval material carries its review digest and no policy digest');
  return { kind, digest: null, review: hex(raw.review, 'approval review') };
}

function normalize(raw) {
  objectOf(raw, ['version', 'site', 'boundary', 'slot', 'sequence', 'policy', 'attachment', 'rules', 'faces'],
    ['admission', 'note'], 'device readback');
  ensure(raw.version === 1, 'version', 'Expected device readback version 1');
  const slot = integer(raw.slot, 1, MAX_TIME, 'slot');
  ensure(slot % 60_000 === 0, 'slot_alignment', 'Readback slot must be an aligned UTC minute');
  const sequence = integer(raw.sequence, 1, 999_999, 'sequence');
  const policy = token(raw.policy, 'readback policy');
  const attachment = material(raw.attachment);
  array(raw.rules, 1, MAX_RULES, 'rules');
  array(raw.faces, 1, MAX_FACES, 'faces');
  const rules = raw.rules.map(rule);
  const identifiers = new Set();
  for (const entry of rules) {
    ensure(!identifiers.has(entry.id), 'readback_rules', 'Readback repeats a rule');
    identifiers.add(entry.id);
  }
  const faces = raw.faces.map(face);
  const shapes = new Set();
  for (const entry of faces) {
    const key = `${entry.source}/${entry.target}/${entry.protocol}`;
    ensure(!shapes.has(key), 'readback_faces', 'Readback repeats a connection shape');
    shapes.add(key);
  }
  ensure(raw.note === undefined || typeof raw.note === 'string', 'readback_document', 'note must be a string');
  const admission = raw.admission === undefined ? null : oneOf(raw.admission, ADMISSIONS, 'admission');
  return {
    version: 1, site: token(raw.site, 'site'), boundary: token(raw.boundary, 'boundary'), slot, sequence,
    policy, attachment, rules, faces, admission,
    ...(raw.note === undefined ? {} : { note: raw.note }),
  };
}

function shape({ source, target, protocol }) {
  return `${source}/${target}/${protocol}`;
}

function overlaps(left, right) {
  return shape(left) === shape(right) && left.ports[0] <= right.ports[1] && right.ports[0] <= left.ports[1];
}

function contained(inner, outer) {
  return shape(inner) === shape(outer) && outer.ports[0] <= inner.ports[0] && inner.ports[1] <= outer.ports[1];
}

function bindSeats(document, boundary) {
  for (const entry of document.faces) {
    ensure(boundary.seats.some((seat) => contained(entry, seat)), 'readback_seat',
      `Readback face ${shape(entry)} ${entry.ports.join('-')} lies outside the registered seats`);
  }
  const faces = document.faces;
  for (let i = 0; i < faces.length; i++) {
    for (let j = i + 1; j < faces.length; j++) {
      ensure(!overlaps(faces[i], faces[j]), 'readback_seat', 'Readback faces overlap');
    }
  }
}

function rowState(row) {
  const document = JSON.parse(row.document);
  return {
    id: row.id, boundary: row.boundary, sequence: row.sequence, slot: row.slot, digest: row.digest,
    registeredAt: row.recorded, late: row.late === 1, admission: document.admission ?? null,
    policy: row.policy, policyDigest: row.policy_digest,
    attachment: { kind: row.attachment_kind, digest: row.attachment_digest },
    rules: document.rules, faces: document.faces, document,
    ...(document.note === undefined ? {} : { note: document.note }),
  };
}

export function currentOf(rows) {
  return rows.filter((row) => !row.late).sort((left, right) =>
    right.sequence - left.sequence || right.id - left.id)[0] ?? null;
}

function latest(q, boundary) {
  return q.get(`SELECT * FROM readbacks WHERE boundary = ? AND late = 0
    ORDER BY sequence DESC, id DESC LIMIT 1`, boundary);
}

function policyDigest(q, document) {
  const stored = q.get('SELECT digest FROM policies WHERE id = ?', document.policy);
  ensure(stored, 'readback_policy', 'Readback names a policy that is not recorded');
  ensure(document.attachment.kind !== 'installation' || document.attachment.digest === stored.digest,
    'approval_material', 'Installation material names another policy digest');
  return stored.digest;
}

export function submitReadback(q, network, raw, now) {
  const document = normalize(raw);
  ensure(document.site === network.document.site, 'wrong_site', 'Readback belongs to another site');
  const boundary = network.boundaries.get(document.boundary);
  ensure(boundary, 'unknown_boundary', 'Readback names a boundary outside the registered network');
  ensure(document.slot <= now, 'readback_future', 'Readback describes a minute that has not started');
  bindSeats(document, boundary);
  const bound = policyDigest(q, document);
  const check = digest(JSON.stringify(document));
  const twin = q.get('SELECT * FROM readbacks WHERE boundary = ? AND sequence = ?', boundary.id, document.sequence);
  if (twin) {
    ensure(twin.digest === check, 'readback_conflict', 'Sequence already carries a different report');
    const state = rowState(twin);
    return {
      id: state.id, boundary: state.boundary, sequence: state.sequence, slot: state.slot, digest: state.digest,
      policy: state.policy, policyDigest: state.policyDigest, attachment: state.attachment, late: state.late,
      previous: null, duplicate: true,
    };
  }
  const highest = q.get('SELECT sequence FROM readbacks WHERE boundary = ? ORDER BY sequence DESC LIMIT 1', boundary.id);
  ensure(!highest || document.sequence > highest.sequence, 'readback_order',
    'Readback sequence must increase within a boundary');
  const current = latest(q, boundary.id);
  const admitted = document.admission === 'late';
  if (admitted) {
    ensure(current, 'readback_order', 'Only a later readback can place an older report in history');
    ensure(document.slot < current.slot, 'readback_late',
      'Late admission must describe a minute older than the current readback');
  } else {
    ensure(!current || document.slot >= current.slot, 'readback_order',
      'A readback older than the current state must be admitted as late');
  }
  q.run(`INSERT INTO readbacks(boundary, sequence, slot, digest, policy, policy_digest,
    attachment_kind, attachment_digest, document, recorded, late) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  boundary.id, document.sequence, document.slot, check, document.policy, bound,
  document.attachment.kind, document.attachment.digest ?? document.attachment.review,
  JSON.stringify(document), now, admitted ? 1 : 0);
  const write = q.get('SELECT * FROM readbacks WHERE boundary = ? AND sequence = ?', boundary.id, document.sequence);
  const prior = current && !admitted ? rowState(current) : null;
  appendEvent(q, now, 'readback-recorded', boundary.id, {
    readback: write.id, sequence: document.sequence, slot: document.slot, policy: document.policy,
    attachment: document.attachment, late: admitted,
    faces: document.faces.map((entry) => ({ ...entry, ports: [...entry.ports] })),
    previous: prior ? { id: prior.id, sequence: prior.sequence, slot: prior.slot } : null,
  });
  return {
    id: write.id, boundary: boundary.id, sequence: document.sequence, slot: document.slot, digest: check,
    policy: document.policy, policyDigest: bound, attachment: document.attachment,
    late: admitted, previous: prior ? prior.sequence : null, duplicate: false,
  };
}

export function registeredReadbacks(q, network) {
  const rows = q.all('SELECT * FROM readbacks ORDER BY id');
  return rows.map((row) => {
    const state = rowState(row);
    ensure(network.boundaries.has(state.boundary), 'readback_integrity',
      'Stored readback names an unregistered boundary');
    ensure(digest(JSON.stringify(state.document)) === state.digest, 'readback_integrity',
      'Stored readback differs from its digest');
    ensure(state.document.site === network.document.site, 'readback_integrity',
      'Stored readback belongs to another site');
    return state;
  });
}

export function readbackHistory(q, network) {
  const rows = registeredReadbacks(q, network);
  return network.document.boundaries.map((boundary) => {
    const history = rows.filter((row) => row.boundary === boundary.id)
      .sort((left, right) => left.id - right.id)
      .map((row) => ({
        id: row.id, sequence: row.sequence, slot: row.slot, readAt: row.registeredAt, late: row.late,
        policy: row.policy, policyDigest: row.policyDigest, attachment: row.attachment,
        digest: row.digest, note: row.note ?? null,
      }));
    const latestRow = currentOf(rows.filter((row) => row.boundary === boundary.id));
    return {
      boundary: boundary.id, seats: boundary.seats, history,
      current: latestRow ? {
        id: latestRow.id, sequence: latestRow.sequence, slot: latestRow.slot, policy: latestRow.policy,
        policyDigest: latestRow.policyDigest, attachment: latestRow.attachment,
      } : null,
    };
  });
}
