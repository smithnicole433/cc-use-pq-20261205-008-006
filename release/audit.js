import { boundedWindow, ensure } from '../config/values.js';
import { pinnedObservations } from '../observe/inventory.js';
import { installation } from '../persistence/database.js';
import { evaluate } from './analysis.js';
import { activeNetwork, readPolicy, savedReview } from './workflow.js';

function eventMatches(q, recorded) {
  const candidates = q.all(`
    SELECT time, subject, details FROM events WHERE kind = 'reviewed' AND subject = ?`,
  recorded.report.candidate.id);
  const matching = candidates.filter((row) => JSON.parse(row.details).digest === recorded.digest);
  if (matching.length !== 1) {
    return false;
  }
  const facts = JSON.parse(matching[0].details);
  return matching[0].time === recorded.created &&
    ['blockers', 'warnings', 'window'].every((field) =>
      JSON.stringify(facts[field]) === JSON.stringify(recorded.report[field]));
}

function grant(q, recorded) {
  const related = q.all(`
    SELECT id, time, details FROM events WHERE kind = 'activated' AND subject = ? ORDER BY id`,
  recorded.report.candidate.id)
    .map(({ details, ...event }) => ({ ...event, facts: JSON.parse(details) }))
    .filter((event) => event.facts.review === recorded.digest);
  ensure(related.length <= 1, 'approval_integrity', 'Candidate has multiple matching approval events');
  const accepted = related[0];
  if (accepted) {
    ensure(recorded.created <= accepted.time && !recorded.report.blockers.length &&
      (!recorded.report.warnings.length || accepted.facts.allowExpansion === true) &&
      accepted.facts.previous === recorded.report.active.id,
    'approval_integrity', 'Activation did not match the saved review');
  }
  return accepted ? { event: accepted.id, at: accepted.time, operator: accepted.facts.operator } : null;
}

export function reconstruct(q, reference) {
  const recorded = savedReview(q, reference);
  const network = activeNetwork(installation(q));
  const { report } = recorded;
  ensure(report.networkDigest === network.digest, 'review_network', 'Network context differs from saved review');
  const window = boundedWindow(report.window);
  const active = readPolicy(q, network, report.active.id);
  const candidate = readPolicy(q, network, report.candidate.id);
  const inputs = pinnedObservations(q, network, report.inputs, window);
  ensure(inputs.every(({ recorded: created }) => created <= recorded.created),
    'review_time_integrity', 'Evidence was registered after the saved review');
  const rebuilt = evaluate(q, network, active, candidate, window, inputs);
  ensure(rebuilt.digest === reference && eventMatches(q, recorded),
    'review_integrity', 'Review cannot be reconstructed from saved evidence and audit event');
  return {
    digest: reference, originalActive: report.active.id, candidate: report.candidate.id,
    signedInputs: inputs.length, blockers: report.blockers, warnings: report.warnings,
    approval: grant(q, recorded), consistent: true,
  };
}
