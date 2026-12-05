import { digest, ensure, lex, SLOT_MS } from '../config/values.js';
import { changesBetween, contractViolations } from '../policy/intervals.js';
import { coverage, observedWindow } from '../observe/inventory.js';

const RECENT_MS = 15 * SLOT_MS;
const MAX_FLOW_GROUPS = 18_000;
const MAX_EVIDENCE_FLOWS = 120_000;

export function reviewTime(window, now) {
  ensure(window.through <= Math.floor(now / SLOT_MS) * SLOT_MS,
    'window_open', 'The review window includes an unclosed minute');
  ensure(now - window.through <= RECENT_MS, 'window_stale', 'The review window ended more than 15 minutes ago');
}

function key(row) {
  return JSON.stringify([row.source, row.target, row.protocol, row.port]);
}

function summarized(selected) {
  const groups = new Map();
  let outside = 0;
  let count = 0;
  for (const observation of selected) {
    count += observation.flows.length;
    ensure(count <= MAX_EVIDENCE_FLOWS, 'window_volume', 'Choose a shorter review window for dense observations');
    for (const flow of observation.flows) {
      const { sourceZone: source, targetZone: target, protocol, port, result } = flow;
      if (!target || target === source) {
        outside += flow.count;
        continue;
      }
      const path = { source, target, protocol, port };
      const identity = key(path);
      let item = groups.get(identity);
      if (!item) {
        ensure(groups.size < MAX_FLOW_GROUPS, 'group_volume', 'Choose a shorter window for path review');
        item = { ...path, passed: 0, dropped: 0 };
        groups.set(identity, item);
      }
      item[result] += flow.count;
    }
  }
  return { groups: [...groups.values()].sort((left, right) => lex(key(left), key(right))), outside };
}

function matching(flow, path) {
  return flow.source === path.source && flow.target === path.target && flow.protocol === path.protocol &&
    flow.port >= path.ports[0] && flow.port <= path.ports[1];
}

function requiredPresence(network, changes) {
  return network.document.contracts.filter((item) => item.minimum > 0).map((item) => {
    const seen = changes.filter((row) => matching(row, item.path))
      .reduce((acc, row) => acc + row.passed, 0);
    return { contract: item.id, minimum: item.minimum, seen, sufficient: seen >= item.minimum };
  });
}

function observedImpact(groups, active, candidate) {
  const rows = groups.map((flow) => ({
    ...flow, active: active.decide(flow), candidate: candidate.decide(flow),
  }));
  const regression = rows.filter((row) => row.passed > 0 && row.active.action === 'allow' &&
    row.candidate.action === 'deny');
  const drift = rows.filter((row) => row.passed > 0 && row.active.action === 'deny');
  const expandedOnObserved = rows.filter((row) => row.dropped > 0 && row.active.action === 'deny' &&
    row.candidate.action === 'allow');
  return { rows, regression, drift, expandedOnObserved };
}

export function evaluate(q, network, active, candidate, window, selected = observedWindow(q, network, window)) {
  const boundary = coverage(network, window, selected);
  const { groups, outside } = summarized(selected);
  const contracts = contractViolations(network, candidate.engine);
  const networkDiff = changesBetween(network, active.engine, candidate.engine);
  const observed = observedImpact(groups, active.engine, candidate.engine);
  const presence = requiredPresence(network, observed.rows);
  const blockers = [];
  if (contracts.length) {
    blockers.push('contract-violations');
  }
  if (observed.regression.length) {
    blockers.push('observed-regressions');
  }
  if (observed.drift.length) {
    blockers.push('active-policy-drift');
  }
  if (!boundary.complete) {
    blockers.push('coverage-incomplete');
  }
  if (presence.some((item) => !item.sufficient)) {
    blockers.push('mandatory-observation-missing');
  }
  const warnings = networkDiff.opened.length ? ['expanded-scope'] : [];
  const report = {
    site: network.document.site, networkDigest: network.digest, window,
    active: { id: active.doc.id, digest: active.digest },
    candidate: { id: candidate.doc.id, digest: candidate.digest },
    inputs: selected.map(({ collector, slot, digest }) => ({ collector, slot, digest })),
    blockers, warnings, coverage: boundary, contracts, presence,
    change: {
      opened: networkDiff.opened, closed: networkDiff.closed,
      shadowed: candidate.doc.rules.map(({ id }) => id).filter((id) => !networkDiff.seen.has(id)),
    },
    observed: {
      distinctPaths: groups.length, outsideDeclaredZonesOrInternal: outside,
      regressions: observed.regression, activeDrift: observed.drift,
      newlyAllowedPreviouslyDropped: observed.expandedOnObserved,
    },
  };
  return { digest: digest(JSON.stringify(report)), report };
}
