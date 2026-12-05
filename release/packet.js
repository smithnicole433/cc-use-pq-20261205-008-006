import { loadNetwork } from '../config/network.js';
import {
  array, boundedWindow, digest, ensure, hex, object, SLOT_MS,
} from '../config/values.js';
import { verifyObservation } from '../observe/wire.js';
import { installation } from '../persistence/database.js';
import { loadPolicy } from '../policy/rules.js';
import { evaluate } from './analysis.js';
import { reconstruct } from './audit.js';
import { activeNetwork, readPolicy, savedReview } from './workflow.js';

const FORMAT = 1;
const MAX_PACKET_ENTRIES = 24 * 120;

function documents(q, bindings) {
  return bindings.map(({ collector, slot, digest: identity }) => {
    const row = q.get(`SELECT envelope FROM observations
      WHERE collector = ? AND slot = ? AND digest = ?`, collector, slot, identity);
    ensure(row, 'review_input_missing', 'Attestation missing for a saved review');
    return JSON.parse(row.envelope);
  });
}

export function packReview(q, hash) {
  return q.read(() => {
    reconstruct(q, hash);
    const { report } = savedReview(q, hash);
    const network = activeNetwork(installation(q));
    return {
      version: FORMAT,
      network: network.document,
      active: readPolicy(q, network, report.active.id).doc,
      candidate: readPolicy(q, network, report.candidate.id).doc,
      window: report.window,
      observations: documents(q, report.inputs),
      reviewed: hash,
    };
  });
}

function checkedAttestations(packet, network, window) {
  const entries = array(packet.observations, 0, MAX_PACKET_ENTRIES, 'observations');
  const seen = new Set();
  const verified = [];
  for (const item of entries) {
    const observation = verifyObservation(network, item);
    const id = observation.collector + '/' + observation.slot;
    ensure(observation.slot >= window.from && observation.slot + SLOT_MS <= window.through,
      'packet_scope', 'Packet observation is outside the claimed window');
    ensure(!seen.has(id), 'packet_duplicate', 'Packet repeats an observed collector minute');
    seen.add(id);
    verified.push(observation);
  }
  return verified.sort((first, second) => first.slot - second.slot ||
    (first.collector < second.collector ? -1 : first.collector > second.collector ? 1 : 0));
}

export function verifyPacket(packet, expected) {
  object(packet, ['version', 'network', 'active', 'candidate', 'window', 'observations', 'reviewed'],
    'review packet');
  object(expected, ['networkDigest', 'reviewDigest'], 'independently recorded digests');
  ensure(packet.version === FORMAT, 'version', 'Unknown review packet version');
  const anchors = {
    networkDigest: hex(expected.networkDigest, 'network digest'),
    reviewDigest: hex(expected.reviewDigest, 'review digest'),
  };
  ensure(packet.reviewed === anchors.reviewDigest, 'packet_anchor', 'Packet is not for the expected review');
  const network = loadNetwork(packet.network);
  ensure(network.digest === anchors.networkDigest, 'packet_network', 'Packet network context does not match');
  const window = boundedWindow(packet.window);
  const active = loadPolicy(packet.active, network);
  const candidate = loadPolicy(packet.candidate, network);
  const evidence = checkedAttestations(packet, network, window);
  const rebuilt = evaluate(null, network, active, candidate, window, evidence);
  ensure(rebuilt.digest === anchors.reviewDigest, 'packet_review', 'Rules or evidence differ from reviewed content');
  return {
    site: network.document.site, networkDigest: anchors.networkDigest, window,
    previous: rebuilt.report.active, proposed: rebuilt.report.candidate,
    reviewDigest: rebuilt.digest, packetChecksum: digest(JSON.stringify(packet)),
    inputCount: evidence.length, coverageComplete: rebuilt.report.coverage.complete,
    findings: { blockers: rebuilt.report.blockers, warnings: rebuilt.report.warnings },
  };
}
