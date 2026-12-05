import { ensure, integer, MAX_TIME } from '../config/values.js';
import { installation } from '../persistence/database.js';
import { activeNetwork, readPolicy, savedReview } from './workflow.js';

function initialized(q, stored, row, details, projected) {
  ensure(projected.active === null && details.network === stored.network.digest,
    'event_init', 'Initialization event is inconsistent');
  const policy = readPolicy(q, stored.network, row.subject);
  ensure(policy.digest === details.baseline, 'event_init', 'Baseline policy digest differs from initial event');
  projected.active = row.subject;
  projected.changedAt = row.time;
}

function staged(q, stored, row, details, projected) {
  ensure(projected.active !== null && details.previous === projected.candidate,
    'event_stage', 'Candidate history is discontinuous');
  ensure(!projected.seen.has(row.subject), 'event_stage', 'A policy identity was staged more than once');
  ensure(readPolicy(q, stored.network, row.subject).digest === details.digest,
    'event_stage', 'Staging digest differs from stored policy');
  projected.seen.add(row.subject);
  projected.candidate = row.subject;
  projected.changedAt = row.time;
}

function approved(q, row, details, projected) {
  const report = savedReview(q, details.review);
  ensure(projected.active === details.previous && projected.candidate === row.subject &&
    report.created <= row.time && report.report.active.id === projected.active &&
    report.report.candidate.id === row.subject && !report.report.blockers.length &&
    (!report.report.warnings.length || details.allowExpansion === true),
  'event_activation', 'Activation differs from its recorded review and candidate');
  projected.active = row.subject;
  projected.candidate = null;
  projected.changedAt = row.time;
}

function reviewed(q, row, details, projected) {
  const { report, created } = savedReview(q, details.digest);
  ensure(created === row.time && report.candidate.id === row.subject && report.candidate.id === projected.candidate
    && report.active.id === projected.active, 'event_review', 'Review context differs from its original installation');
}

export function inspectLedger(q) {
  return q.read(() => {
    const state = installation(q);
    const stored = { network: activeNetwork(state) };
    const events = q.all(`SELECT * FROM events WHERE kind IN ('initialized','staged','reviewed','activated')
      ORDER BY id`);
    const projected = { active: null, candidate: null, changedAt: null, seen: new Set() };
    let previous = 0;
    const counts = { initialized: 0, staged: 0, reviewed: 0, activated: 0 };
    for (const row of events) {
      integer(row.time, 1, MAX_TIME, 'event time');
      ensure(row.time >= previous, 'event_order', 'Policy activity clock moved backwards');
      previous = row.time;
      const details = JSON.parse(row.details);
      if (row.kind === 'initialized') {
        initialized(q, stored, row, details, projected);
        projected.seen.add(row.subject);
      } else if (row.kind === 'staged') {
        staged(q, stored, row, details, projected);
      } else if (row.kind === 'reviewed') {
        reviewed(q, row, details, projected);
      } else {
        approved(q, row, details, projected);
      }
      counts[row.kind]++;
    }
    ensure(projected.active === state.active && projected.candidate === state.candidate &&
      projected.changedAt === state.changed_at && projected.seen.size === q.get('SELECT count(*) AS n FROM policies').n,
    'installation_integrity', 'The saved installation differs from its lifecycle evidence');
    return {
      site: stored.network.document.site, consistent: true, active: projected.active,
      staged: projected.candidate, countedActivity: counts, lastChange: projected.changedAt,
    };
  });
}
