import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const code = ['cmd', 'config', 'observe', 'persistence', 'policy', 'release', 'tests'];
for (const group of code) {
  for (const entry of readdirSync(group, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.js')) {
      continue;
    }
    const path = join(entry.parentPath, entry.name);
    const child = spawnSync(process.execPath, ['--check', path], { stdio: 'inherit' });
    if (child.status !== 0) {
      throw child.error ?? new Error(`Syntax verification failed for ${path}`);
    }
  }
}
