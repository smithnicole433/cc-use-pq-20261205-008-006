import { PROTOCOLS } from '../config/network.js';
import { boundedWindow, integer, MAX_PORT, MAX_TIME, object, oneOf, token } from '../config/values.js';
import { inventoryPage, submit } from '../observe/inventory.js';
import { eventPage, installation, store } from '../persistence/database.js';
import { explainSlot } from '../observe/provenance.js';
import { slice } from './slices.js';
import { handover } from './handover.js';
import { packReview } from './packet.js';
import { inspectLedger } from './ledger.js';
import { preliminary } from './precheck.js';
import { trace } from '../policy/trace.js';
import { reconstruct } from './audit.js';
import { activeNetwork, approve, install, readPolicy, saveReview, savedReview, stagePolicy } from './workflow.js';
import { submitReadback, readbackHistory } from '../observe/readback.js';
import { evaluate as evaluateReadback } from './readback.js';

export function boundaryService({ database, clock = Date.now }) {
  const q = store(database);
  function now() {
    return integer(clock(), 1, MAX_TIME, 'clock');
  }

  return {
    close: q.close,
    install: (network, baseline) => q.write(() => install(q, network, baseline, now())),
    stage: (rules) => q.write(() => stagePolicy(q, rules, now())),
    submit: (evidence) => q.write(() => submit(q, activeNetwork(installation(q)), evidence, now())),
    readback: (evidence) => q.write(() => submitReadback(q, activeNetwork(installation(q)), evidence, now())),
    readbacks: () => q.read(() => readbackHistory(q, activeNetwork(installation(q)))),
    readbackCheck: (input) => evaluateReadback(q, input),
    review: (window) => q.write(() => saveReview(q, window, now())),
    approve: (input) => q.write(() => approve(q, input, now())),
    getReview: (hash) => q.read(() => savedReview(q, hash)),
    history: (after, limit) => eventPage(q, integer(after, 0, Number.MAX_SAFE_INTEGER, 'after'),
      integer(limit, 1, 100, 'limit')),
    slice: (hash, filter) => slice(q, hash, filter),
    handover: (expected, bootstrap = false) => handover(q, expected, bootstrap),
    pack: (hash) => packReview(q, hash),
    ledger: () => inspectLedger(q),
    reconstruct: (hash) => q.read(() => reconstruct(q, hash)),
    inventory(window, collector = null) {
      const span = boundedWindow(window);
      const filter = collector === null ? null : token(collector, 'collector');
      return q.read(() => inventoryPage(q, activeNetwork(installation(q)), span, filter));
    },
    precheck(rule = null) {
      return preliminary(q, rule === null ? null : token(rule, 'rule'));
    },
    observation(collector, slot) {
      return q.read(() => explainSlot(q, activeNetwork(installation(q)), collector, slot));
    },
    status() {
      return q.read(() => {
        const state = installation(q);
        const network = activeNetwork(state);
        const active = readPolicy(q, network, state.active);
        const candidate = state.candidate && readPolicy(q, network, state.candidate);
        return {
          site: network.document.site, networkDigest: network.digest,
          active: { id: state.active, digest: active.digest },
          candidate: candidate ? { id: state.candidate, digest: candidate.digest } : null,
          changedAt: state.changed_at,
        };
      });
    },
    explain(input) {
      object(input, ['source', 'target', 'protocol', 'port'], 'flow');
      const protocol = oneOf(input.protocol, PROTOCOLS, 'protocol');
      const port = integer(input.port, 1, MAX_PORT, 'port');
      return q.read(() => {
        const state = installation(q);
        const network = activeNetwork(state);
        const active = readPolicy(q, network, state.active);
        const candidate = state.candidate ? readPolicy(q, network, state.candidate) : null;
        return trace(network, active, candidate, { ...input, protocol, port });
      });
    },
  };
}
