import { PROTOCOLS } from '../config/network.js';
import { ensure, integer, MAX_PORT, object, oneOf, token } from '../config/values.js';
import { activeNetwork, readPolicy, savedReview } from './workflow.js';
import { installation } from '../persistence/database.js';
import { ranges } from '../policy/intervals.js';

function selects(flow, input) {
  return flow.source === input.source && flow.target === input.target && flow.protocol === input.protocol &&
    (!input.port || (flow.port ? flow.port === input.port : flow.ports[0] <= input.port && input.port <= flow.ports[1]));
}

function pathFilter(network, input) {
  object(input, ['source', 'target', 'protocol', 'port'], 'review selector');
  const source = token(input.source, 'source');
  const target = token(input.target, 'target');
  ensure(network.zones.has(source) && network.zones.has(target) && source !== target,
    'path_zones', 'Use two known different zones');
  const protocol = oneOf(input.protocol, PROTOCOLS, 'protocol');
  const port = input.port === null ? null : integer(input.port, 1, MAX_PORT, 'port');
  return { source, target, protocol, port };
}

export function slice(q, digest, input) {
  return q.read(() => {
    const { report } = savedReview(q, digest);
    const network = activeNetwork(installation(q));
    ensure(report.networkDigest === network.digest, 'review_network', 'Review used another network context');
    const selector = pathFilter(network, input);
    const old = readPolicy(q, network, report.active.id);
    const next = readPolicy(q, network, report.candidate.id);
    ensure(old.digest === report.active.digest && next.digest === report.candidate.digest,
      'review_integrity', 'Reviewed policy digests changed');
    const directions = ranges(selector, [old.engine, next.engine], selector.port ?? 1, selector.port ?? MAX_PORT);
    return {
      review: digest, selector, window: report.window,
      policy: {
        before: old.doc.id, after: next.doc.id,
        portions: directions.map(({ ports, decisions: [before, after] }) => ({ ports, before, after })),
      },
      findings: {
        violations: report.contracts.filter(({ path }) => selects(path, selector)),
        regressions: report.observed.regressions.filter((row) => selects(row, selector)),
        priorDrift: report.observed.activeDrift.filter((row) => selects(row, selector)),
        expandedScope: report.change.opened.filter((row) => selects(row, selector)),
      },
    };
  });
}
