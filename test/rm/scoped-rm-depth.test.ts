import * as bunTest from 'bun:test';
import { mkdtempSync, mkdirSync, rmSync, symlinkSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';

import { analyzeBash, isScopedWithinTree } from '../../src/lib/bash';
import type { SafePathsConfig } from '../../src/lib/config';
import { bashScopedRm } from '../../src/rules/bash-scoped-rm';

const defaultSafePathsConfig: SafePathsConfig = {};
// A real checkout supplies the project marker the cwd rule requires.
const repo = path.resolve(import.meta.dir, '../..');
const home = homedir();

const rm = (command: string, cwd: string | null = repo): string =>
  bashScopedRm(analyzeBash(command, { cwd }), defaultSafePathsConfig).kind;

bunTest.test.each([
  `rm -r ${repo}/apps/mobile/node_modules/.cache/tsc-node`,
  `rm -rf ${repo}/app/android/app/build`,
  `rm -rf ${repo}/packages/x/node_modules`,
  `rm -rf ${repo}/tools/.cloudflare`,
  `rm -rf ${repo}/a/b/c/__pycache__`,
  `rm -rf ${repo}/web/.yarn/cache`,
  `rm -rf ${home}/Library/Developer/Xcode/DerivedData/Synthetic-abc123`,
  `rm -rf ${home}/dev/other-repo/pkg/node_modules`,
  'rm -r apps/mobile/node_modules/.cache/tsc-node',
  'f=$(mktemp /tmp/x.XXXXXX); rm -f "$f"',
  'f=$(mktemp); rm -f "$f"',
  'd=$(mktemp -d /tmp/x.XXXXXX); rm -rf "$d"',
])('allows scoped removal: %s', (command) => {
  bunTest.expect(rm(command)).toBe('allow');
});

bunTest.test.each([
  `rm -rf ${repo}/src`,
  `rm -rf ${repo}/apps/mobile/src`,
  `rm -rf ${repo}/node_modules/../src`,
  `rm -rf ${repo}/apps/node_modules/../../src`,
  'rm -rf apps/node_modules/../../src',
  `rm -rf ${repo}/*`,
  'rm -rf *',
  'rm -rf /build',
  'rm -rf /usr/local/build',
  '/bin/rm -rf /node_modules',
  'rm -rf "$target/node_modules"',
  'rm -rf "$(pwd)"/build/..',
  'mktemp(){ printf %s /Users/example; }; f=$(mktemp); rm -f "$f"',
  'f=$(mktemp); f=/etc/passwd; rm -f "$f"',
  'f=$(mktemp); rm -f $f.bak',
])('blocks unscoped removal: %s', (command) => {
  bunTest.expect(rm(command)).toBe('deny');
});

// The test HOME lives under a safe temp root, so home rules are checked on a synthetic home.
bunTest.test('home and shallow-cwd rules hold for a synthetic home', () => {
  const fakeHome = '/tripwire-home-fixture';

  const scoped = (target: string, cwd: string | null) =>
    isScopedWithinTree(target, cwd, [], fakeHome);

  bunTest
    .expect(scoped(`${fakeHome}/Library/Developer/Xcode/DerivedData/Synthetic-1`, null))
    .toBe(true);
  bunTest.expect(scoped(`${fakeHome}/dev/repo/pkg/node_modules`, null)).toBe(true);
  bunTest.expect(scoped(`${fakeHome}/build`, null)).toBe(false);
  bunTest.expect(scoped(`${fakeHome}/Documents/node_modules`, null)).toBe(false);
  bunTest.expect(scoped(`${fakeHome}/dev/build`, null)).toBe(false);
  bunTest.expect(scoped(`${fakeHome}/Documents/node_modules`, fakeHome)).toBe(false);
  bunTest.expect(scoped('/usr/build', '/')).toBe(false);
  bunTest.expect(scoped('/usr/local/build', '/usr')).toBe(false);
  // Depth alone is not a project: system roots never are, whatever sits below them.
  bunTest.expect(scoped('/usr/local/build', '/usr/local')).toBe(false);
});

bunTest.test('a symlink under a scope name still resolves to its real target', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'scoped-rm-'));

  try {
    mkdirSync(path.join(root, 'apps', 'node_modules'), { recursive: true });
    symlinkSync('/usr', path.join(root, 'apps', 'node_modules', 'escape'));

    bunTest.expect(rm('rm -rf apps/node_modules/escape/', root)).toBe('deny');
    bunTest.expect(rm('rm -rf apps/node_modules/escape/bin', root)).toBe('deny');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
