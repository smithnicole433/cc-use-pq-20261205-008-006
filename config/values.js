import { createHash } from 'node:crypto';

export const MAX_TIME = Date.UTC(9999, 11, 31, 23, 59, 59, 999);
export const SLOT_MS = 60_000;
export const MAX_SLOTS = 120;
export const MAX_PORT = 65535;

export class InputError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function ensure(test, code, message) {
  if (!test) {
    throw new InputError(code, message);
  }
}

export function object(raw, keys, where) {
  ensure(raw && typeof raw === 'object' && !Array.isArray(raw)
    && Object.keys(raw).length === keys.length && keys.every((key) => Object.hasOwn(raw, key)),
  'shape', `${where} requires exactly: ${keys.join(', ')}`);
}

export function objectOf(raw, required, optional, where) {
  const allowed = [...required, ...optional];
  ensure(raw && typeof raw === 'object' && !Array.isArray(raw)
    && required.every((key) => Object.hasOwn(raw, key))
    && Object.keys(raw).every((key) => allowed.includes(key)),
  'shape', `${where} requires: ${required.join(', ')}${optional.length ? ` (optionally ${optional.join(', ')})` : ''}`);
}

export function integer(value, min, max, field) {
  ensure(Number.isSafeInteger(value) && !Object.is(value, -0) && value >= min && value <= max,
    'integer', `${field} must be an integer in ${min}..${max}`);
  return value;
}

export function decimal(value, min, max, field) {
  ensure(typeof value === 'string' && /^(?:0|[1-9][0-9]*)$/.test(value),
    'decimal', `${field} must be a decimal integer`);
  return integer(Number(value), min, max, field);
}

export function token(value, field) {
  ensure(typeof value === 'string' && /^[a-z][a-z0-9-]{0,39}$/.test(value),
    'identifier', `${field} must be a lowercase identifier`);
  return value;
}

export function oneOf(value, allowed, field) {
  ensure(allowed.includes(value), 'choice', `${field} must be one of ${allowed.join(', ')}`);
  return value;
}

export function array(value, min, max, field) {
  ensure(Array.isArray(value) && value.length >= min && value.length <= max,
    'array', `${field} must contain ${min}..${max} items`);
  return value;
}

export function unique(values, key, field) {
  const found = new Set();
  for (const entry of values) {
    const id = key(entry);
    ensure(!found.has(id), 'duplicate', `${field} repeats ${id}`);
    found.add(id);
  }
  return values;
}

export function byId(values, key) {
  return new Map(values.map((entry) => [key(entry), entry]));
}

export function lex(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function aligned(time, field) {
  integer(time, SLOT_MS, MAX_TIME, field);
  ensure(time % SLOT_MS === 0, 'slot_alignment', `${field} must be an aligned UTC minute`);
  return time;
}

export function boundedWindow(value) {
  object(value, ['from', 'through'], 'window');
  const from = aligned(value.from, 'from');
  const through = aligned(value.through, 'through');
  ensure(through > from && through - from <= MAX_SLOTS * SLOT_MS, 'window', 'Use 1..120 closed minutes');
  return { from, through };
}

export function span(raw) {
  array(raw, 2, 2, 'ports');
  const first = integer(raw[0], 1, MAX_PORT, 'first port');
  return [first, integer(raw[1], first, MAX_PORT, 'last port')];
}

export function digest(data) {
  return createHash('sha256').update(data).digest('hex');
}

export function hex(value, field) {
  ensure(typeof value === 'string' && /^[0-9a-f]{64}$/.test(value), 'digest', `${field} must be SHA-256 hex`);
  return value;
}

export function encoded(value, size, field) {
  ensure(typeof value === 'string' && value.length === 4 * Math.ceil(size / 3),
    'base64', `Invalid ${field} length`);
  const bytes = Buffer.from(value, 'base64');
  ensure(bytes.length === size && bytes.toString('base64') === value, 'base64', `${field} is not canonical`);
  return bytes;
}
