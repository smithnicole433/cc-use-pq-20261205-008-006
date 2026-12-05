import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signObservation } from '../observe/wire.js';
import { boundaryService } from '../release/service.js';

export const SLOT = 1_800_000_000_000;
export const WINDOW = { from: SLOT, through: SLOT + 60_000 };
export const NOW = SLOT + 120_000;
export const SITE = 'campus-heat';
export const PRIMARY = '192.0.2.1';
export const CONTROL = '198.51.100.2';
export const OFFICE = '203.0.113.4';

export function keys() {
  const pair = generateKeyPairSync('ed25519');
  return { ...pair, encoded: pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64') };
}

export function path(source, target, ports, protocol = 'tcp') {
  return { source, target, ports, protocol };
}

export const UPLINK = path('relay', 'desk', [4000, 4003]);
export const LOCKED = path('admin', 'relay', [4500, 6500]);
export const EXTRA = path('relay', 'desk', [4500, 4510], 'udp');
export const BASE_RULE = { id: 'keep-uplink', action: 'allow', path: UPLINK };

export function network(primary, other = null) {
  return {
    version: 1, site: SITE,
    zones: [
      { id: 'relay', networks: ['192.0.2.0/26', '192.0.2.128/26'] },
      { id: 'desk', networks: ['198.51.100.0/24'] },
      { id: 'admin', networks: ['203.0.113.0/28'] },
    ],
    collectors: [
      { id: 'relay-observer', zone: 'relay', publicKey: primary.encoded },
      ...(other ? [{ id: 'desk-observer', zone: 'desk', publicKey: other.encoded }] : []),
    ],
    contracts: [
      { id: 'needed', kind: 'required', path: UPLINK, minimum: 3 },
      { id: 'never', kind: 'forbidden', path: LOCKED, minimum: 0 },
    ],
  };
}

export function policy(id = 'before', rules = [BASE_RULE]) {
  return { version: 1, site: SITE, id, rules };
}

export function flow(overrides = {}) {
  return { source: PRIMARY, target: CONTROL, protocol: 'tcp', port: 4001,
    result: 'passed', count: 5, ...overrides };
}

export function observation(overrides = {}) {
  return {
    version: 1, site: SITE, collector: 'relay-observer', slot: SLOT, status: 'complete',
    flows: [flow()], ...overrides,
  };
}

export function setup(t, dual = false) {
  const root = mkdtempSync(join(tmpdir(), 'heat-review-test-'));
  const database = join(root, 'test.sqlite');
  const primary = keys();
  const other = dual ? keys() : null;
  const rawNetwork = network(primary, other);
  let reading = NOW;
  const clock = () => reading;
  let service = boundaryService({ database, clock });
  const registered = service.install(rawNetwork, policy());
  t.after(() => {
    service.close();
    rmSync(root, { recursive: true, force: true });
  });
  return {
    root, database, clock, primary, other, rawNetwork, registered,
    get service() { return service; },
    setTime(time) { reading = time; },
    reopen() {
      service.close();
      service = boundaryService({ database, clock });
      return service;
    },
    attest(overrides = {}) {
      return signObservation(observation(overrides), primary.privateKey);
    },
    record(overrides = {}) {
      return service.submit(signObservation(observation(overrides), primary.privateKey));
    },
  };
}
