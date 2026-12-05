import { contractViolations, ranges } from './intervals.js';
import { locate } from '../config/network.js';

function includes(path, selected) {
  return path.source === selected.source && path.target === selected.target &&
    path.protocol === selected.protocol && path.ports[0] <= selected.port && selected.port <= path.ports[1];
}

function explanation(ruleSet, flow) {
  const { doc, engine } = ruleSet;
  if (!flow.source || !flow.target || flow.source === flow.target) {
    return { id: doc.id, ...engine.decide(flow), matches: [], equivalentRange: null };
  }
  const matches = engine.chains(flow).filter((rule) => includes(rule.path, flow))
    .map(({ id, action, path }) => ({ id, action, ports: path.ports }));
  const equivalentRange = ranges(flow, [engine]).find((entry) =>
    entry.ports[0] <= flow.port && flow.port <= entry.ports[1]).ports;
  return { id: doc.id, ...engine.decide(flow), matches, equivalentRange };
}

export function trace(network, active, candidate, input) {
  const flow = { source: locate(network, input.source), target: locate(network, input.target),
    protocol: input.protocol, port: input.port };
  return {
    zones: flow,
    active: explanation(active, flow),
    candidate: candidate ? explanation(candidate, flow) : null,
    obligations: network.document.contracts.filter(({ path }) => includes(path, flow))
      .map(({ id, kind, minimum }) => ({ id, kind, minimum })),
    candidateViolations: candidate ? contractViolations(network, candidate.engine).filter(({ path }) =>
      includes(path, flow)).map(({ contract }) => contract) : [],
  };
}
