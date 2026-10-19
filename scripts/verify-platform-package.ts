import { accessSync, constants, readFileSync } from 'node:fs';
import path from 'node:path';

import packageManifest from '../package.json' with { type: 'json' };
import platformManifest from '../packages/darwin-arm64/package.json' with { type: 'json' };

if (platformManifest.version !== packageManifest.version) {
  throw new Error('Tripwire package versions do not match');
}

if (platformManifest.author !== packageManifest.author) {
  throw new Error('Tripwire package authors do not match');
}

const root = path.join(import.meta.dir, '..');
const platformRoot = path.join(root, 'packages', 'darwin-arm64');

for (const [label, manifest] of [
  ['root', packageManifest],
  ['platform', platformManifest],
] as const) {
  for (const required of ['LICENSE', 'README.md']) {
    if (!manifest.files.includes(required)) {
      throw new Error(`Tripwire ${label} package does not list ${required}`);
    }
  }
}

for (const required of ['LICENSE', 'README.md']) {
  accessSync(path.join(root, required), constants.R_OK);
  accessSync(path.join(platformRoot, required), constants.R_OK);
}

if (
  readFileSync(path.join(root, 'LICENSE'), 'utf8') !==
  readFileSync(path.join(platformRoot, 'LICENSE'), 'utf8')
) {
  throw new Error('Tripwire platform LICENSE differs from the root LICENSE');
}

const executable = path.join(import.meta.dir, '..', 'packages', 'darwin-arm64', 'bin', 'tripwire');

accessSync(executable, constants.X_OK);

const version = Bun.spawnSync([executable, '--version'], { stderr: 'inherit', stdout: 'pipe' });

if (version.exitCode !== 0 || version.stdout.toString().trim() !== platformManifest.version) {
  throw new Error('Tripwire platform executable version does not match its package');
}

process.stdout.write(`${platformManifest.version}\n`);
