import { PROTOCOLS, pathShape } from '../config/network.js';
import { array, digest, ensure, object, oneOf, token, unique } from '../config/values.js';

export function loadPolicy(raw, network) {
  object(raw, ['version', 'site', 'id', 'rules'], 'policy');
  ensure(raw.version === 1, 'version', 'Expected policy version 1');
  ensure(raw.site === network.document.site, 'wrong_site', 'Policy belongs to another site');
  const rules = unique(array(raw.rules, 0, 256, 'rules').map((rule) => {
    object(rule, ['id', 'action', 'path'], 'rule');
    return {
      id: token(rule.id, 'rule id'),
      action: oneOf(rule.action, ['allow', 'deny'], 'rule action'),
      path: pathShape(rule.path, network.zones),
    };
  }), (entry) => entry.id, 'rule ids');
  const doc = { version: 1, site: raw.site, id: token(raw.id, 'policy id'), rules };
  return { doc, digest: digest(JSON.stringify(doc)), engine: compile(doc) };
}

export function linkKey(source, target, protocol) {
  return `${source}/${target}/${protocol}`;
}

function compile(policy) {
  const links = new Map();
  for (const rule of policy.rules) {
    const key = linkKey(rule.path.source, rule.path.target, rule.path.protocol);
    if (!links.has(key)) {
      links.set(key, []);
    }
    links.get(key).push(rule);
  }
  return {
    chains(path) {
      return links.get(linkKey(path.source, path.target, path.protocol)) ?? [];
    },
    decide({ source, target, protocol, port }) {
      const stopped = (reason) => ({ action: 'deny', rule: null, reason });
      if (!source || !target || source === target) {
        return stopped('out-of-scope');
      }
      for (const rule of links.get(linkKey(source, target, protocol)) ?? []) {
        if (rule.path.ports[0] <= port && port <= rule.path.ports[1]) {
          return { action: rule.action, rule: rule.id, reason: 'matched' };
        }
      }
      return stopped('default-deny');
    },
  };
}

export function paths(network) {
  const ids = network.document.zones.map(({ id }) => id);
  return ids.flatMap((source) => ids.filter((target) => source !== target)
    .flatMap((target) => PROTOCOLS.map((protocol) => ({ source, target, protocol }))));
}
