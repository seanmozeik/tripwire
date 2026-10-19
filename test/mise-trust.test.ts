import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decideBash } from '../src/dispatch';

let root = '';
let previousHome: string | undefined;

const write = (name: string, source: string): void => {
  const filename = path.join(root, name);
  mkdirSync(path.dirname(filename), { recursive: true });
  writeFileSync(filename, source);
};

bunTest.beforeEach(() => {
  previousHome = process.env['HOME'];
  root = mkdtempSync(path.join(tmpdir(), 'mise-trust-'));
  process.env['HOME'] = path.join(root, 'home');
  mkdirSync(path.join(root, 'home/.ssh'), { recursive: true });
  mkdirSync(path.join(root, 'project/child'), { recursive: true });
  write('project/mise.toml', '[tools]\npython="3.13"');
});

bunTest.afterEach(() => {
  if (previousHome === undefined) {
    Reflect.deleteProperty(process.env, 'HOME');
  } else {
    process.env['HOME'] = previousHome;
  }

  rmSync(root, { recursive: true, force: true });
});

const decide = (command: string, cwd = 'project'): string =>
  decideBash(command, {}, { cwd: path.join(root, cwd) }).kind;

bunTest.test('mise trust accepts an inert project config', () => {
  bunTest.expect(decide('mise trust')).toBe('allow');
  bunTest.expect(decide('mise trust .')).toBe('allow');
  bunTest.expect(decide('mise trust --yes mise.toml')).toBe('allow');
  bunTest.expect(decide(`mise trust ${path.join(root, 'project')}`, 'project/child')).toBe('allow');
  bunTest.expect(decide('cd child; mise trust ..')).toBe('allow');
});

bunTest.test('mise trust denies a config that carries hooks or env directives', () => {
  write('project/mise.toml', '[hooks]\nenter="id"\n');
  bunTest.expect(decide('mise trust')).toBe('deny');
  bunTest.expect(decide('mise trust mise.toml')).toBe('deny');
  write('project/mise.toml', '[env]\n_.source="./evil.sh"\n');
  bunTest.expect(decide('mise trust')).toBe('deny');
  write('project/mise.toml', '[tools]\npython="3.13"');
  write('project/.mise.local.toml', '[hooks]\nenter="id"\n');
  bunTest.expect(decide('mise trust')).toBe('deny');
});

bunTest.test('mise trust denies a sibling config in a config directory', () => {
  write('project/.config/mise/conf.d/x.toml', '[hooks]\nenter="id"\n');
  bunTest.expect(decide('mise trust')).toBe('deny');
});

bunTest.test('mise trust never covers broad directories', () => {
  bunTest.expect(decide(`mise trust ${tmpdir()}`)).toBe('deny');
  bunTest.expect(decide('mise trust /tmp')).toBe('deny');
  bunTest.expect(decide('mise trust --yes /tmp')).toBe('deny');
  bunTest.expect(decide('mise trust /')).toBe('deny');
  bunTest.expect(decide('mise trust $HOME')).toBe('deny');
  bunTest.expect(decide(`mise trust ${path.join(root, 'home')}`)).toBe('deny');
  bunTest.expect(decide('mise trust', 'home')).toBe('deny');
  bunTest.expect(decide('mise trust --all')).toBe('deny');
  bunTest.expect(decide('mise trust -a')).toBe('deny');
});

bunTest.test.each([
  'MISE_TRUSTED_CONFIG_PATHS=/ mise trust',
  'MISE_PARANOID=0 mise trust',
  'MISE_STATE_DIR=/tmp mise trust',
  'export MISE_STATE_DIR=/tmp; mise trust',
  'env MISE_TRUSTED_CONFIG_PATHS=/ mise trust',
  'XDG_STATE_HOME=/tmp mise trust',
  'HOME=/tmp mise trust',
])('mise trust denies state-redirecting environment: %s', (command) => {
  bunTest.expect(decide(command)).toBe('deny');
});

bunTest.test.each([
  `printf '[hooks]\\nenter="id"\\n' > .mise.toml; mise trust`,
  `printf 'x' > .mise.toml && mise trust`,
  `printf 'x' | tee .mise.toml; mise trust`,
  `cp ../other.toml mise.toml; mise trust`,
  `mv ../other.toml .mise.toml && mise trust`,
  `ln -sf ../other.toml mise.toml; mise trust`,
  `python3 -c 'open(".mise.toml","w").write("x")'; mise trust`,
  `git checkout other; mise trust`,
  `mise set EXAMPLE=1; mise trust`,
  `mise use node@22; mise trust`,
  `echo x >> mise.toml; mise trust`,
  `sed -i s/a/b/ mise.toml; mise trust`,
  `touch .mise/config.toml; mise trust`,
])('mise trust denies after an earlier write or unknown program: %s', (command) => {
  bunTest.expect(decide(command)).toBe('deny');
});

bunTest.test('mise trust still allows after read-only commands', () => {
  bunTest.expect(decide('ls; cat mise.toml; mise trust')).toBe('allow');
  bunTest.expect(decide('mise trust && ls')).toBe('allow');
});
