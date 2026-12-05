import { loadNetwork } from '../config/network.js';
import { boundedWindow, digest, ensure, hex, object, token } from '../config/values.js';
import { appendEvent, installation } from '../persistence/database.js';
import { contractViolations } from '../policy/intervals.js';
import { loadPolicy } from '../policy/rules.js';
import { evaluate, reviewTime } from './analysis.js';

export function activeNetwork(state) {
  const network = loadNetwork(JSON.parse(state.network));
  ensure(network.digest === state.network_digest, 'network_integrity', 'Network context failed consistency check');
  return network;
}

export function readPolicy(q, network, id) {
  const row = q.get('SELECT * FROM policies WHERE id = ?', id);
  ensure(row, 'policy_missing', 'Policy is missing');
  const policy = loadPolicy(JSON.parse(row.document), network);
  ensure(policy.digest === row.digest && policy.doc.id === id, 'policy_integrity', 'Stored policy failed consistency check');
  return policy;
}

function writePolicy(q, policy) {
  q.run('INSERT INTO policies VALUES (?, ?, ?)', policy.doc.id, policy.digest, JSON.stringify(policy.doc));
}

export function install(q, raw, baseline, now) {
  const network = loadNetwork(raw);
  const policy = loadPolicy(baseline, network);
  ensure(!contractViolations(network, policy.engine).length, 'baseline_contract', 'Baseline violates a hard network contract');
  ensure(!q.get('SELECT 1 FROM installation'), 'already_initialized', 'Installation already exists');
  writePolicy(q, policy);
  q.run('INSERT INTO installation VALUES (1, ?, ?, ?, NULL, ?)',
    JSON.stringify(network.document), network.digest, policy.doc.id, now);
  appendEvent(q, now, 'initialized', policy.doc.id,
    { network: network.digest, baseline: policy.digest });
  return { site: network.document.site, baseline: policy.doc.id, networkDigest: network.digest };
}

export function stagePolicy(q, raw, now) {
  const state = installation(q);
  const parsed = loadPolicy(raw, activeNetwork(state));
  const previous = q.get('SELECT digest FROM policies WHERE id = ?', parsed.doc.id);
  if (previous) {
    ensure(previous.digest === parsed.digest, 'policy_id_conflict', 'Policy ID already identifies a different rule set');
    return { id: parsed.doc.id, digest: parsed.digest, staged: state.candidate === parsed.doc.id, duplicate: true };
  }
  writePolicy(q, parsed);
  q.run('UPDATE installation SET candidate = ?, changed_at = ? WHERE singleton = 1', parsed.doc.id, now);
  appendEvent(q, now, 'staged', parsed.doc.id, { digest: parsed.digest, previous: state.candidate });
  return { id: parsed.doc.id, digest: parsed.digest, staged: true, duplicate: false };
}

function candidateReview(q, state, network, window) {
  ensure(state.candidate !== null, 'candidate_missing', 'No staged candidate');
  const active = readPolicy(q, network, state.active);
  const candidate = readPolicy(q, network, state.candidate);
  return evaluate(q, network, active, candidate, window);
}

export function saveReview(q, raw, now) {
  const window = boundedWindow(raw);
  reviewTime(window, now);
  const state = installation(q);
  const result = candidateReview(q, state, activeNetwork(state), window);
  const write = q.run('INSERT INTO reviews VALUES (?, ?, ?) ON CONFLICT(digest) DO NOTHING',
    result.digest, JSON.stringify(result.report), now);
  if (write.changes) {
    appendEvent(q, now, 'reviewed', state.candidate,
      { digest: result.digest, blockers: result.report.blockers, warnings: result.report.warnings, window });
  }
  return result;
}

export function savedReview(q, hash) {
  const row = q.get('SELECT * FROM reviews WHERE digest = ?', hex(hash, 'review'));
  ensure(row, 'review_missing', 'Review is not recorded');
  ensure(digest(row.report) === row.digest, 'review_integrity', 'Stored review differs from its digest');
  return { digest: row.digest, created: row.created, report: JSON.parse(row.report) };
}

function activationEvidence(q, active, review) {
  const row = q.get(`
    SELECT details FROM events WHERE kind = 'activated' AND subject = ? ORDER BY id DESC LIMIT 1`, active);
  return row && JSON.parse(row.details).review === review;
}

export function approve(q, input, now) {
  object(input, ['digest', 'expectedActive', 'operator', 'allowExpansion'], 'approval');
  const expected = token(input.expectedActive, 'expected active policy');
  const operator = token(input.operator, 'operator');
  ensure(typeof input.allowExpansion === 'boolean', 'approval', 'allowExpansion must be a boolean');
  const known = savedReview(q, input.digest);
  const state = installation(q);
  ensure(known.report.active.id === expected, 'active_changed', 'Expected policy does not match the reviewed policy');
  if (state.active === known.report.candidate.id && activationEvidence(q, state.active, known.digest)) {
    const event = q.get(`SELECT details FROM events WHERE kind = 'activated' AND subject = ?
      ORDER BY id DESC LIMIT 1`, state.active);
    const details = JSON.parse(event.details);
    ensure(details.operator === operator && details.allowExpansion === input.allowExpansion,
      'approval_conflict', 'Review was already applied using different approval facts');
    return { policy: state.active, review: known.digest, duplicate: true };
  }
  ensure(state.active === expected, 'active_changed', 'Expected active policy changed');
  ensure(state.candidate === known.report.candidate.id, 'candidate_changed', 'Review was for a different candidate');
  reviewTime(known.report.window, now);
  const current = candidateReview(q, state, activeNetwork(state), known.report.window);
  ensure(current.digest === known.digest, 'review_stale', 'Decision inputs changed since the review');
  ensure(!current.report.blockers.length, 'review_blocked', 'Review contains blockers');
  ensure(!current.report.warnings.length || input.allowExpansion,
    'expansion_not_acknowledged', 'Scope expansion requires explicit acknowledgement');
  q.run('UPDATE installation SET active = ?, candidate = NULL, changed_at = ? WHERE singleton = 1',
    current.report.candidate.id, now);
  appendEvent(q, now, 'activated', current.report.candidate.id, {
    previous: expected, review: current.digest, operator, allowExpansion: input.allowExpansion,
  });
  return { policy: current.report.candidate.id, review: current.digest, duplicate: false };
}
