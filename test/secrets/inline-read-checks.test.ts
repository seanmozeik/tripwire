import * as bunTest from 'bun:test';
import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';

import { decide, decideBash } from '../../src/dispatch';
import { setReadAllowPaths } from '../../src/lib/read-allow-paths';

let home = '';
let cwd = '';
let previousHome: string | undefined;

bunTest.beforeEach(() => {
  previousHome = process.env['HOME'];
  home = realpathSync(mkdtempSync(path.join(tmpdir(), 'tripwire-read-checks-')));
  process.env['HOME'] = home;
  bunTest.expect(homedir()).toBe(home);
  cwd = path.join(home, 'project');
  mkdirSync(cwd);

  for (const file of ['a.txt', 'b.txt', 'seed.json', '.npmrc', 'secrets.json']) {
    writeFileSync(path.join(cwd, file), 'fixture');
  }
});

bunTest.afterEach(() => {
  if (previousHome === undefined) {
    Reflect.deleteProperty(process.env, 'HOME');
  } else {
    process.env['HOME'] = previousHome;
  }

  setReadAllowPaths([]);
  rmSync(home, { recursive: true, force: true });
});

const read = (file: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    tool_name: 'Read',
    tool_input: { file_path: file },
    cwd,
  });

const python = (file: string) =>
  decideBash(
    `python3 - <<'PY'\nfor i in range(24): open("seed.json")\nopen("${file}")\nPY`,
    { readProtect: { allowPaths: [cwd] } },
    { cwd },
  );

const registry = (target: string) => {
  const replacement = path.join(home, 'registry-link');
  symlinkSync(path.join('project', target), replacement);
  renameSync(replacement, path.join(home, '.npmrc'));
};

bunTest.test('a home registry link and its target remain protected after ordinary reads', () => {
  registry('a.txt');
  symlinkSync('a.txt', path.join(cwd, 'alias'));
  bunTest.expect(python('.npmrc').kind).toBe('allow');
  bunTest.expect(python('a.txt').rule).toBe('read-npmrc');
  bunTest.expect(python('alias').rule).toBe('read-npmrc');
  bunTest.expect(read('~/.npmrc').rule).toBe('read-npmrc');
  bunTest.expect(read('~/.npmrc.bak').rule).toBe('read-npmrc');
});

bunTest.test('a new inline decision sees a retargeted home registry link', () => {
  registry('a.txt');
  bunTest.expect(python('a.txt').kind).toBe('deny');
  bunTest.expect(python('b.txt').kind).toBe('allow');
  registry('b.txt');
  bunTest.expect(python('b.txt').kind).toBe('deny');
  bunTest.expect(python('a.txt').kind).toBe('allow');
});

bunTest.test('a dangling registry link still names a protected target', () => {
  registry('future.txt');
  bunTest.expect(python('future.txt').rule).toBe('read-npmrc');
  bunTest.expect(python('b.txt').kind).toBe('allow');
});

bunTest.test('the scratch and configured data exceptions do not expose a registry link', () => {
  registry('secrets.json');
  bunTest.expect(read(path.join(cwd, 'secrets.json')).rule).toBe('read-npmrc');
  bunTest.expect(python('secrets.json').rule).toBe('read-npmrc');
  registry('b.txt');
  bunTest.expect(read(path.join(cwd, 'secrets.json')).kind).toBe('allow');
});
