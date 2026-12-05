import { ensure, SLOT_MS } from '../config/values.js';
import { appendEvent } from '../persistence/database.js';
import { verifyObservation } from './wire.js';

function current(q, collector, slot) {
  return q.get(`SELECT * FROM observations WHERE collector = ? AND slot = ?
    ORDER BY number DESC LIMIT 1`, collector, slot);
}

function flowId(flow) {
  return JSON.stringify([flow.source, flow.target, flow.protocol, flow.port, flow.result]);
}

function accumulates(earlier, later) {
  const counts = new Map(later.map((flow) => [flowId(flow), flow.count]));
  return earlier.every((flow) => (counts.get(flowId(flow)) ?? 0) >= flow.count);
}

export function submit(q, network, raw, now) {
  const item = verifyObservation(network, raw);
  ensure(item.slot + SLOT_MS <= now, 'open_slot', 'Observation minute has not closed');
  const duplicate = q.get('SELECT number, status FROM observations WHERE collector = ? AND slot = ? AND digest = ?',
    item.collector, item.slot, item.digest);
  if (duplicate) {
    return { collector: item.collector, slot: item.slot, digest: item.digest, revision: duplicate.number,
      status: duplicate.status, duplicate: true };
  }
  const latest = current(q, item.collector, item.slot);
  if (latest) {
    ensure(latest.status === 'partial' && item.status === 'complete', 'slot_final',
      'Only completion of a previously partial slot can change this minute');
    const prior = verifyObservation(network, JSON.parse(latest.envelope));
    ensure(prior.digest === latest.digest && accumulates(prior.flows, item.flows),
      'erased_observation', 'Completed observation cannot remove previously attested traffic');
  }
  const number = latest ? latest.number + 1 : 1;
  q.run('INSERT INTO observations VALUES (?, ?, ?, ?, ?, ?, ?)',
    item.collector, item.slot, number, item.digest, item.status, JSON.stringify(item.observation), now);
  appendEvent(q, now, latest ? 'coverage-completed' : 'coverage-recorded', item.collector,
    { slot: item.slot, number, digest: item.digest, status: item.status });
  return { collector: item.collector, slot: item.slot, digest: item.digest, revision: number, status: item.status,
    duplicate: false };
}

export function observedWindow(q, network, { from, through }) {
  const rows = q.all(`
    SELECT * FROM observations o
    WHERE slot >= ? AND slot < ? AND NOT EXISTS (
      SELECT 1 FROM observations newer WHERE newer.collector = o.collector AND newer.slot = o.slot
      AND newer.number > o.number
    ) ORDER BY slot, collector`, from, through);
  return rows.map((row) => {
    const item = verifyObservation(network, JSON.parse(row.envelope));
    ensure(item.digest === row.digest && item.status === row.status && item.slot === row.slot &&
      item.collector === row.collector, 'observation_integrity', 'Stored observation differs from signed context');
    return item;
  });
}

export function coverage(network, window, selected) {
  const seen = new Map(selected.map((item) => [`${item.collector}/${item.slot}`, item.status]));
  const collectors = [];
  for (const collector of network.document.collectors) {
    const row = { id: collector.id, zone: collector.zone, complete: 0, partial: [], missing: [] };
    for (let minute = window.from; minute < window.through; minute += SLOT_MS) {
      const status = seen.get(`${collector.id}/${minute}`);
      if (status === 'complete') {
        row.complete++;
      } else {
        row[status === 'partial' ? 'partial' : 'missing'].push(minute);
      }
    }
    collectors.push(row);
  }
  return {
    complete: collectors.every((entry) => !entry.partial.length && !entry.missing.length),
    collectors,
  };
}

export function pinnedObservations(q, network, inputs, window) {
  const used = new Set();
  return inputs.map((binding) => {
    const id = [binding.collector, binding.slot].join('/');
    ensure(!used.has(id) && binding.slot >= window.from && binding.slot < window.through,
      'review_input_scope', 'Saved observation scope is invalid');
    used.add(id);
    const row = q.get(`
      SELECT * FROM observations WHERE collector = ? AND slot = ? AND digest = ?`,
    binding.collector, binding.slot, binding.digest);
    ensure(row, 'review_input_missing', 'Saved review refers to a missing observation');
    const item = verifyObservation(network, JSON.parse(row.envelope));
    ensure(item.digest === row.digest && item.collector === row.collector && item.slot === row.slot &&
      item.status === row.status, 'observation_integrity', 'Saved observation no longer matches signed content');
    return { ...item, recorded: row.recorded };
  });
}

export function inventoryPage(q, network, window, collector) {
  const selected = observedWindow(q, network, window);
  const boundary = coverage(network, window, selected);
  ensure(collector === null || network.collectors.has(collector), 'unknown_collector', 'Unknown collector');
  return {
    window, complete: boundary.complete,
    collectors: boundary.collectors.filter(({ id }) => collector === null || collector === id),
    attestations: selected.filter((item) => collector === null || item.collector === collector)
      .map(({ collector, slot, digest, status, flows }) => ({ collector, slot, digest, status, flowGroups: flows.length })),
  };
}
