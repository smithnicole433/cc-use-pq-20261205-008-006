import { aligned, ensure, token } from '../config/values.js';
import { verifyObservation } from './wire.js';

function flowIdentity(flow) {
  return JSON.stringify([flow.source, flow.target, flow.protocol, flow.port, flow.result]);
}

function summarise(record) {
  const counts = { passed: 0, dropped: 0, unattributed: 0 };
  for (const flow of record.flows) {
    counts[flow.result] += flow.count;
    if (!flow.targetZone || flow.targetZone === flow.sourceZone) {
      counts.unattributed += flow.count;
    }
  }
  return counts;
}

function difference(earlier, later) {
  const original = new Map(earlier.flows.map((flow) => [flowIdentity(flow), flow.count]));
  const gained = later.flows.reduce((total, flow) => {
    const previous = original.get(flowIdentity(flow)) ?? 0;
    ensure(flow.count >= previous, 'observation_integrity', 'Final observation reduces an attested count');
    original.delete(flowIdentity(flow));
    return total + flow.count - previous;
  }, 0);
  ensure(original.size === 0, 'observation_integrity', 'Final observation removed earlier evidence');
  return gained;
}

export function explainSlot(q, network, collectorId, minute) {
  const collector = token(collectorId, 'collector id');
  const slot = aligned(minute, 'slot');
  ensure(network.collectors.has(collector), 'unknown_collector', 'Collector not configured');
  const rows = q.all('SELECT * FROM observations WHERE collector = ? AND slot = ? ORDER BY number', collector, slot);
  ensure(rows.length <= 2, 'observation_integrity', 'Unexpected number of observation versions');
  const timeline = [];
  let last;
  for (const row of rows) {
    const envelope = verifyObservation(network, JSON.parse(row.envelope));
    ensure(row.number === timeline.length + 1 && envelope.digest === row.digest && envelope.slot === slot &&
      envelope.collector === collector && envelope.status === row.status, 'observation_integrity',
    'Stored observation differs from its signed envelope');
    ensure(!last || (last.status === 'partial' && envelope.status === 'complete'
      && last.recorded <= row.recorded), 'observation_integrity', 'Unexpected order of observation revisions');
    const totals = summarise(envelope);
    timeline.push({
      version: row.number, digest: row.digest, state: row.status, registeredAt: row.recorded, totals,
      newlyObserved: last ? difference(last, envelope) : totals.passed + totals.dropped,
    });
    last = { ...envelope, recorded: row.recorded };
  }
  return { collector, zone: network.collectors.get(collector).zone, slot,
    state: timeline.at(-1)?.state ?? 'missing', timeline };
}
