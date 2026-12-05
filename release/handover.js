import { digest, ensure, token } from '../config/values.js';
import { installation } from '../persistence/database.js';
import { reconstruct } from './audit.js';
import { activeNetwork, readPolicy } from './workflow.js';

function initial(q, active, network) {
  const row = q.get(`SELECT id, time, details FROM events WHERE kind='initialized' AND subject=?`, active.doc.id);
  ensure(row, 'handover_missing', 'Initial policy has no installation event');
  const evidence = JSON.parse(row.details);
  ensure(evidence.baseline === active.digest && evidence.network === network.digest, 'handover_integrity',
    'Installation evidence does not match approved configuration');
  return { basis: 'trusted-installation', event: row.id, time: row.time, review: null, operator: null };
}

function approved(q, active, row) {
  const evidence = JSON.parse(row.details);
  const verified = reconstruct(q, evidence.review);
  ensure(verified.approval?.event === row.id && verified.candidate === active.doc.id, 'handover_integrity',
    'Approval does not certify this reference policy');
  return {
    basis: 'review', event: row.id, time: row.time, review: verified.digest, operator: verified.approval.operator,
  };
}

function ticket(network, active, decision) {
  const handover = {
    version: 1, site: network.document.site, networkDigest: network.digest,
    policy: active.doc, policyDigest: active.digest,
    boundaries: network.document.zones, decision,
  };
  return { handover, digest: digest(JSON.stringify(handover)) };
}

export function handover(q, expected, permitBootstrap) {
  const request = token(expected, 'expected approved reference');
  ensure(typeof permitBootstrap === 'boolean', 'bootstrap_flag', 'bootstrap option must be boolean');
  return q.read(() => {
    const state = installation(q);
    ensure(state.active === request, 'active_changed', 'Approved policy changed before handover');
    const network = activeNetwork(state);
    const active = readPolicy(q, network, state.active);
    const row = q.get(`
      SELECT id, time, details FROM events WHERE kind='activated' AND subject=? ORDER BY id DESC LIMIT 1`, request);
    if (row) {
      return ticket(network, active, approved(q, active, row));
    }
    ensure(permitBootstrap, 'handover_bootstrap', 'Bootstrap reference has no observational approval');
    return ticket(network, active, initial(q, active, network));
  });
}
