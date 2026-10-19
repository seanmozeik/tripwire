import * as bunTest from 'bun:test';
import { createHash } from 'node:crypto';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decideBash } from '../../src/dispatch';

const quote = (source: string): string => `'${source.replaceAll("'", String.raw`'\''`)}'`;

let root = '';
let helper = '';
let linkedHelper = '';

const digest = (file: string): string =>
  createHash('sha256').update(readFileSync(file)).digest('hex');

bunTest.beforeAll(() => {
  root = realpathSync(mkdtempSync(path.join(tmpdir(), 'tripwire-reviewed-writers-')));
  mkdirSync(path.join(root, 'real'));
  helper = path.join(root, 'real', 'helper.ts');
  writeFileSync(helper, 'export const run = () => 1;\n');
  symlinkSync(path.join(root, 'real'), path.join(root, 'linked'));
  linkedHelper = path.join(root, 'linked', 'helper.ts');
});

bunTest.afterAll(() => {
  rmSync(root, { force: true, recursive: true });
});

const decideWith = (command: string, reviewed: string): string =>
  decideBash(
    command,
    { inlineImports: { reviewedModules: [{ path: reviewed, sha256: digest(helper) }] } },
    { cwd: root },
  ).kind;

const importFrom = (specifier: string): string =>
  `bun -e ${quote(`import ${JSON.stringify(specifier)}`)}`;

bunTest.test('a pinned import through real directories is allowed', () => {
  bunTest.expect(decideWith(importFrom('./real/helper.ts'), helper)).toBe('allow');
});

bunTest.test('a module under a symbolic link directory never matches', () => {
  bunTest.expect(decideWith(importFrom('./linked/helper.ts'), linkedHelper)).toBe('deny');
  bunTest.expect(decideWith(importFrom('./linked/helper.ts'), helper)).toBe('deny');
  bunTest.expect(decideWith(importFrom(linkedHelper), linkedHelper)).toBe('deny');
});

bunTest.test.each([
  'ln -sfn other real',
  'ln -s other linked2',
  'mv other real',
  'cp -r other real',
  'cp other/evil.ts real/helper.ts',
  'install -m 644 other/evil.ts real/helper.ts',
  'rsync -a other/ real/',
  'tar xf other.tar',
  'tar -xf other.tar -C real',
  'unzip other.zip -d real',
  'git checkout other',
  'git restore real/helper.ts',
  'git reset --hard',
  'git stash pop',
  'git apply change.patch',
  'git merge other',
  'git rebase other',
  'git pull',
  'curl -o real/helper.ts http://example.test/x',
  'wget -O real/helper.ts http://example.test/x',
  'dd if=other/evil.ts of=real/helper.ts',
  'tee real/helper.ts < other/evil.ts',
  'sed -i s/a/b/ real/helper.ts',
  'rm real/helper.ts',
  'truncate -s 0 real/helper.ts',
  'unknown-program --flag',
  "python3 -c 'print(1)'",
  "node -e 'console.log(1)'",
])('an earlier command that can replace the module denies the import: %s', (earlier) => {
  const command = `${earlier}; ${importFrom('./real/helper.ts')}`;

  bunTest.expect(decideWith(command, helper), command).toBe('deny');
});

bunTest.test.each([
  'ls real',
  'cat real/helper.ts',
  'git status',
  'git diff --stat',
  'rg -n run real',
  'wc -l real/helper.ts',
])('an earlier read-only command keeps the import allowed: %s', (earlier) => {
  const command = `${earlier}; ${importFrom('./real/helper.ts')}`;

  bunTest.expect(decideWith(command, helper), command).toBe('allow');
});

bunTest.test.each([
  'cp other/evil.ts real/helper.ts',
  'ln -sfn other real',
  'mv other real',
  "python3 -c 'print(1)'",
])('a command that runs after or beside the import also denies it: %s', (other) => {
  bunTest
    .expect(decideWith(`${importFrom('./real/helper.ts')} & ${other}`, helper), other)
    .toBe('deny');
  bunTest
    .expect(decideWith(`${importFrom('./real/helper.ts')} | ${other}`, helper), other)
    .toBe('deny');
});
