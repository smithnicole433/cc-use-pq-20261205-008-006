import { sign, verify } from 'node:crypto';
import { collectorKey, ipAddress, locate, PROTOCOLS } from '../config/network.js';
import { aligned, array, digest, encoded, ensure, integer, lex, MAX_PORT, object, oneOf, token, unique } from '../config/values.js';

const DOMAIN = 'district-heat.boundary-observation.v1';

function normalizeFlow(raw) {
  object(raw, ['source', 'target', 'protocol', 'port', 'result', 'count'], 'flow');
  return {
    source: ipAddress(raw.source), target: ipAddress(raw.target),
    protocol: oneOf(raw.protocol, PROTOCOLS, 'protocol'),
    port: integer(raw.port, 1, MAX_PORT, 'port'),
    result: oneOf(raw.result, ['passed', 'dropped'], 'result'),
    count: integer(raw.count, 1, 1_000_000, 'count'),
  };
}

function flowKey({ source, target, protocol, port, result }) {
  return `${source}/${target}/${protocol}/${port}/${result}`;
}

function document(raw) {
  object(raw, ['version', 'site', 'collector', 'slot', 'status', 'flows'], 'observation');
  ensure(raw.version === 1, 'version', 'Expected observation version 1');
  const flows = unique(array(raw.flows, 0, 300, 'flows').map(normalizeFlow), flowKey, 'flows');
  flows.sort((left, right) => lex(flowKey(left), flowKey(right)));
  return {
    version: 1, site: token(raw.site, 'site'), collector: token(raw.collector, 'collector'),
    slot: aligned(raw.slot, 'slot'),
    status: oneOf(raw.status, ['complete', 'partial'], 'status'), flows,
  };
}

function message(raw) {
  return Buffer.from(JSON.stringify([DOMAIN, raw]));
}

export function signObservation(raw, privateKey) {
  ensure(privateKey?.asymmetricKeyType === 'ed25519' && privateKey.type === 'private',
    'collector_key', 'Use an Ed25519 private key');
  const declared = document(raw);
  return { document: declared, signature: sign(null, message(declared), privateKey).toString('base64') };
}

export function verifyObservation(network, envelope) {
  object(envelope, ['document', 'signature'], 'signed observation');
  const declared = document(envelope.document);
  ensure(declared.site === network.document.site, 'wrong_site', 'Observation belongs to a different site');
  const identity = network.collectors.get(declared.collector);
  ensure(identity, 'unknown_collector', 'Collector is not registered');
  const bytes = message(declared);
  ensure(verify(null, bytes, collectorKey(identity.publicKey), encoded(envelope.signature, 64, 'signature')),
    'bad_signature', 'Observation signature does not match its collector');
  const flows = declared.flows.map((flow) => {
    const sourceZone = locate(network, flow.source);
    const targetZone = locate(network, flow.target);
    ensure(sourceZone === identity.zone, 'collector_scope', 'Observation attributes traffic to an unauthorized source');
    return { ...flow, sourceZone, targetZone };
  });
  return {
    observation: { document: declared, signature: envelope.signature },
    digest: digest(bytes), slot: declared.slot, collector: identity.id, status: declared.status, flows,
  };
}
