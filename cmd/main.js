import { createPrivateKey } from 'node:crypto';
import { closeSync, fstatSync, openSync, readSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { decimal, ensure, MAX_PORT, MAX_TIME } from '../config/values.js';
import { signObservation } from '../observe/wire.js';
import { verifyPacket } from '../release/packet.js';
import { boundaryService } from '../release/service.js';

const string = { type: 'string' };
const limits = { document: 1024 * 1024, evidence: 64 * 1024 * 1024, key: 8192 };

function bytes(path, max) {
  const file = openSync(path, 'r');
  try {
    const stat = fstatSync(file);
    const { size } = stat;
    ensure(stat.isFile() && size <= max, 'input_size', 'Input must be a regular file within its limit');
    const value = Buffer.alloc(size + 1);
    let offset = 0;
    while (offset <= size) {
      const count = readSync(file, value, offset, value.length - offset);
      if (count === 0) {
        break;
      }
      offset += count;
    }
    ensure(offset === size, 'input_changed', 'Input size changed during read');
    return value.subarray(0, size);
  } finally {
    closeSync(file);
  }
}

function json(path, cap = limits.document) {
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes(path, cap)));
}

function flags(args, schema, required) {
  const { values } = parseArgs({ args, options: schema });
  for (const name of required) {
    ensure(values[name], 'argument_missing', `Provide --${name}`);
  }
  return values;
}

function window(values) {
  return {
    from: decimal(values.from, 1, MAX_TIME, 'from'),
    through: decimal(values.through, 1, MAX_TIME, 'through'),
  };
}

function write(result) {
  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
}

const task = (required, run, optional = {}) => ({
  schema: { ...Object.fromEntries(required.map((key) => [key, string])), ...optional }, required, run,
});

const operations = {
  init: task(['network', 'baseline'], (service, options) => service.install(json(options.network), json(options.baseline))),
  stage: task(['input'], (service, options) => service.stage(json(options.input))),
  submit: task(['input'], (service, options) => service.submit(json(options.input))),
  readback: task(['input'], (service, options) => service.readback(json(options.input))),
  readbacks: task([], (service) => service.readbacks()),
  'readback-check': task(['contract'], (service, options) => service.readbackCheck({
    contract: options.contract, boundary: options.boundary ?? null,
  }), { boundary: string }),
  inventory: task(['from', 'through'], (service, options) => service.inventory(window(options), options.collector),
    { collector: string }),
  observation: task(['collector', 'slot'], (service, options) => service.observation(options.collector,
    decimal(options.slot, 1, MAX_TIME, 'slot'))),
  precheck: task([], (service, options) => service.precheck(options.rule), { rule: string }),
  review: task(['from', 'through'], (service, options) => service.review(window(options))),
  approval: task(['digest', 'expects', 'operator'], (service, options) => service.approve({
    digest: options.digest, expectedActive: options.expects, operator: options.operator,
    allowExpansion: options['allow-expansion'],
  }), { 'allow-expansion': { type: 'boolean', default: false } }),
  report: task(['digest'], (service, options) => service.getReview(options.digest)),
  slice: task(['digest','source','target','protocol'], (service, options) => service.slice(options.digest, {
    source: options.source, target: options.target, protocol: options.protocol,
    port: options.port ? decimal(options.port, 1, MAX_PORT, 'port') : null,
  }), { port: string }),
  handover: task(['expects'], (service, options) => service.handover(options.expects, options.bootstrap),
    { bootstrap: { type: 'boolean', default: false } }),
  pack: task(['digest'], (service, options) => service.pack(options.digest)),
  ledger: task([], (service) => service.ledger()),
  audit: task(['digest'], (service, options) => service.reconstruct(options.digest)),
  trace: task(['source', 'target', 'protocol', 'port'], (service, options) => service.explain({
    source: options.source, target: options.target, protocol: options.protocol,
    port: decimal(options.port, 1, MAX_PORT, 'port'),
  })),
  status: task([], (service) => service.status()),
  history: task([], (service, options) => service.history(
    decimal(options.after ?? '0', 0, Number.MAX_SAFE_INTEGER, 'after'),
    decimal(options.limit ?? '25', 1, 100, 'limit')), { after: string, limit: string }),
};

function local(command, args) {
  const action = operations[command];
  const settings = flags(args, { database: string, ...action.schema }, ['database', ...action.required]);
  const service = boundaryService({ database: settings.database });
  try {
    write(action.run(service, settings));
  } finally {
    service.close();
  }
}

function verify(args) {
  const spec = task(['input', 'network-digest', 'review-digest']);
  const values = flags(args, spec.schema, spec.required);
  write(verifyPacket(json(values.input, limits.evidence), {
    networkDigest: values['network-digest'], reviewDigest: values['review-digest'],
  }));
}

function sign(args) {
  const values = flags(args, { input: string, 'private-key': string }, ['input', 'private-key']);
  const privateKey = createPrivateKey(bytes(values['private-key'], limits.key));
  write(signObservation(json(values.input), privateKey));
}

try {
  const [command, ...args] = process.argv.slice(2);
  if (command === 'sign') {
    sign(args);
  } else if (command === 'verify') {
    verify(args);
  } else if (!command || command === '--help') {
    process.stdout.write('供热通信边界审查台\nsign | verify | ' + Object.keys(operations).join(' | ') + '\n');
  } else {
    ensure(Object.hasOwn(operations, command), 'unknown_command', 'Unknown command');
    local(command, args);
  }
} catch (error) {
  process.stderr.write(`${error.code ? error.code + ': ' : ''}${error.message}\n`);
  process.exitCode = 1;
}
