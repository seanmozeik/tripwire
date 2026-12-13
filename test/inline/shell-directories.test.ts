import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decideBash } from '../../src/dispatch';

const root = mkdtempSync(path.join(tmpdir(), 'shell-cwd-'));
const read = 'python3 -c \'print(open("note").read())\'';
const node = 'node -e \'require("fs").readFileSync("note")\'';

bunTest.beforeAll(() => {
  for (const name of ['one', 'two', 'other']) {
    mkdirSync(path.join(root, name, 'child'), { recursive: true });
    writeFileSync(path.join(root, name, '.env'), 'fixture');
  }

  symlinkSync('.env', path.join(root, 'other', 'note'));
  symlinkSync('../.env', path.join(root, 'other', 'child', 'note'));
  symlinkSync('other/child', path.join(root, 'alias'));
});

bunTest.afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

const check = (source: string): string => decideBash(source, {}, { cwd: root }).kind;

bunTest.test.each([
  `if test -f x; then cd one; else cd two; fi; ${read}`,
  `if test -f x; then cd one; else cd two; fi; cd child; ${node}`,
  `if test -f x; then cd one; else cd two; fi; ( ${read} )`,
  `if test -f x; then d=one; else d=two; fi; cd "$d" && ${read}`,
  `cd -L -- two && ${node}`,
  `cd -P two && ${read}`,
  `cd two && cd ../one && cd - && ${read}`,
  `cd two && cd ../one && cd "$OLDPWD" && ${node}`,
])('checks each shell path reaching the interpreter: %s', (source) => {
  bunTest.expect(check(source)).toBe('allow');
  bunTest.expect(check(source.replace('two', 'other'))).toBe('deny');
});

bunTest.test.each([
  `if test -f x; then cd one; else cd "$UNKNOWN"; fi; ${read}`,
  `if test -f x; then cd one; else cd missing; fi; ${read}`,
  `if test -f x; then cd one; else cd two; fi; cd "$UNKNOWN"; ${read}`,
  `if test -f x; then cd one; else cd two; fi; for x in a b; do cd "$DIR"; done; ${read}`,
  `cd -P alias/..; ${read}`,
  `cd -P alias; ${node}`,
  `cd -; ${read}`,
  `cd one; OLDPWD=../other; cd -; ${read}`,
  `cd one; CDPATH=../other cd child; ${node}`,
  `cd -- --; ${node}`,
])('cannot reuse earlier directory facts: %s', (source) => {
  bunTest.expect(check(source)).toBe('deny');
});
