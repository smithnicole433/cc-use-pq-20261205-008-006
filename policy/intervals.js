import { MAX_PORT } from '../config/values.js';
import { paths } from './rules.js';

export function ranges(path, engines, start = 1, end = MAX_PORT) {
  const pivots = new Set([start, end + 1]);
  for (const engine of engines) {
    for (const { path: { ports } } of engine.chains(path)) {
      if (ports[0] <= end && ports[1] >= start) {
        pivots.add(Math.max(start, ports[0]));
        pivots.add(Math.min(end + 1, ports[1] + 1));
      }
    }
  }
  const boundaries = [...pivots].sort((a, b) => a - b);
  return boundaries.slice(0, -1).map((startPort, index) => ({
    ports: [startPort, boundaries[index + 1] - 1],
    decisions: engines.map((engine) => engine.decide({ ...path, port: startPort })),
  }));
}

export function contractViolations(network, candidate) {
  const all = [];
  for (const contract of network.document.contracts) {
    const expected = contract.kind === 'required' ? 'allow' : 'deny';
    const { path } = contract;
    for (const { ports, decisions: [actual] } of ranges(path, [candidate], ...path.ports)) {
      if (actual.action !== expected) {
        all.push({ contract: contract.id, path: { ...path, ports }, expected, actual });
      }
    }
  }
  return all;
}

export function changesBetween(network, active, candidate) {
  const opened = [];
  const closed = [];
  const seen = new Set();
  for (const path of paths(network)) {
    const segments = ranges(path, [active, candidate]);
    for (const { ports, decisions: [before, after] } of segments) {
      if (after.rule !== null) {
        seen.add(after.rule);
      }
      if (before.action !== after.action) {
        const target = after.action === 'allow' ? opened : closed;
        target.push({ ...path, ports, priorRule: before.rule, candidateRule: after.rule });
      }
    }
  }
  return { opened, closed, seen };
}

function sameRule(a, b) {
  return a.rule === b.rule && a.action === b.action;
}

function mergeAdjacent(values) {
  const result = [];
  for (const item of values) {
    const before = result.at(-1);
    if (before && before.ports[1] + 1 === item.ports[0] && sameRule(before.winner, item.winner)) {
      before.ports[1] = item.ports[1];
    } else {
      result.push(item);
    }
  }
  return result;
}

export function ruleReachability(ruleSet, filter = null) {
  const reports = [];
  for (const rule of ruleSet.doc.rules) {
    if (filter !== null && filter !== rule.id) {
      continue;
    }
    const { path } = rule;
    const spans = ranges(path, [ruleSet.engine], ...path.ports)
      .map(({ ports, decisions }) => ({ ports, winner: decisions[0] }));
    const effective = mergeAdjacent(spans.filter(({ winner }) => winner.rule === rule.id));
    const shadowed = mergeAdjacent(spans.filter(({ winner }) => winner.rule !== rule.id));
    reports.push({
      id: rule.id, action: rule.action, path,
      status: !effective.length ? 'shadowed' : shadowed.length ? 'partly-shadowed' : 'effective',
      effective: effective.map(({ ports }) => ports), shadowed,
    });
  }
  return reports;
}
