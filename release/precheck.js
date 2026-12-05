import { ensure, lex } from '../config/values.js';
import { changesBetween, contractViolations, ruleReachability } from '../policy/intervals.js';
import { installation } from '../persistence/database.js';
import { activeNetwork, readPolicy } from './workflow.js';

function summarizeChanges(entries) {
  const partitions = new Map();
  for (const entry of entries) {
    const label = [entry.source, entry.target, entry.protocol].join('/');
    let item = partitions.get(label);
    if (!item) {
      item = { source: entry.source, target: entry.target, protocol: entry.protocol, ports: 0, ranges: [] };
      partitions.set(label, item);
    }
    const [first, last] = entry.ports;
    item.ports += last - first + 1;
    item.ranges.push({ from: first, through: last, priorRule: entry.priorRule, candidateRule: entry.candidateRule });
  }
  return [...partitions.entries()].sort(([left], [right]) => lex(left, right)).map(([, item]) => item);
}

function partitionViolations(violations) {
  const partitions = new Map();
  for (const violation of violations) {
    const set = partitions.get(violation.contract) ?? [];
    set.push({ ports: violation.path.ports, requiredAction: violation.expected,
      actualAction: violation.actual.action, winningRule: violation.actual.rule });
    partitions.set(violation.contract, set);
  }
  return Object.fromEntries(partitions);
}

export function preliminary(q, filter) {
  return q.read(() => {
    const state = installation(q);
    const network = activeNetwork(state);
    const active = readPolicy(q, network, state.active);
    ensure(state.candidate, 'candidate_missing', 'No staged candidate');
    const candidate = readPolicy(q, network, state.candidate);
    const coverage = ruleReachability(candidate, filter);
    ensure(filter === null || coverage.length === 1, 'rule_missing', 'No such rule in the candidate');
    const { opened, closed } = changesBetween(network, active.engine, candidate.engine);
    const violations = contractViolations(network, candidate.engine);
    return {
      active: active.doc.id, candidate: candidate.doc.id,
      obligationsSatisfied: violations.length === 0,
      violationsByContract: partitionViolations(violations),
      opened: summarizeChanges(opened), closed: summarizeChanges(closed),
      ruleReachability: coverage,
    };
  });
}
