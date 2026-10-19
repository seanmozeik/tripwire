import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { Effect, Schema } from 'effect';

import { decideBash } from '../../src/dispatch';
import { ConfigSchema } from '../../src/lib/config';

const quote = (source: string): string => `'${source.replaceAll("'", String.raw`'\''`)}'`;

let root = '';
let helper = '';
let other = '';
let link = '';

bunTest.beforeAll(() => {
  root = realpathSync(mkdtempSync(path.join(tmpdir(), 'tripwire-reviewed-')));
  mkdirSync(path.join(root, 'tools'));
  helper = path.join(root, 'tools', 'helper.ts');
  other = path.join(root, 'tools', 'unlisted.ts');
  link = path.join(root, 'tools', 'alias.ts');
  writeFileSync(helper, 'export const run = () => 1;\n');
  writeFileSync(other, 'export const run = () => 2;\n');
  symlinkSync(other, link);
});

bunTest.afterAll(() => {
  rmSync(root, { force: true, recursive: true });
});

const decide = (source: string, runner = 'bun', reviewed: readonly string[] = [helper]) =>
  decideBash(
    `${runner} -e ${quote(source)}`,
    { inlineImports: { reviewedModules: reviewed } },
    { cwd: root },
  ).kind;

bunTest.test('listed local script may be imported statically and dynamically', () => {
  bunTest
    .expect(decide('import { run } from "./tools/helper.ts"; console.log(run())'))
    .toBe('allow');
  bunTest.expect(decide(`import { run } from ${JSON.stringify(helper)}; run()`)).toBe('allow');
  bunTest.expect(decide('import "./tools/helper.ts"')).toBe('allow');
  bunTest.expect(decide('const m = await import("./tools/helper.ts"); m.run()')).toBe('allow');
  bunTest.expect(decide('import("./tools/helper.ts")', 'node')).toBe('allow');
});

bunTest.test('unlisted, symlinked, missing, and default imports stay blocked', () => {
  bunTest.expect(decide('import { run } from "./tools/unlisted.ts"; run()')).toBe('deny');
  bunTest.expect(decide('import { run } from "./tools/alias.ts"; run()')).toBe('deny');
  bunTest.expect(decide('import { run } from "./tools/missing.ts"; run()')).toBe('deny');
  bunTest.expect(decide('import("./tools/unlisted.ts")', 'node')).toBe('deny');
  bunTest.expect(decide('import { run } from "./tools/helper.ts"; run()', 'bun', [])).toBe('deny');
  bunTest
    .expect(decideBash(`bun -e ${quote('import "./tools/helper.ts"')}`, {}, { cwd: root }).kind)
    .toBe('deny');
});

bunTest.test('a listed symlink resolves to its real file only', () => {
  bunTest.expect(decide('import "./tools/alias.ts"', 'bun', [link])).toBe('allow');
  bunTest.expect(decide('import "./tools/unlisted.ts"', 'bun', [link])).toBe('allow');
  bunTest.expect(decide('import "./tools/helper.ts"', 'bun', [link])).toBe('deny');
});

bunTest.test('computed dynamic imports and helper arguments stay blocked', () => {
  bunTest.expect(decide('const n = "./tools/helper.ts"; await import(n + "")')).toBe('deny');
  bunTest.expect(decide('await import("./tools/helper.ts", { with: {} })')).toBe('deny');
  bunTest
    .expect(
      decide('import { run } from "./tools/helper.ts"; run(() => require("fs").rmSync("/x"))'),
    )
    .toBe('deny');
});

const decode = (value: unknown) =>
  Schema.decodeUnknownEffect(ConfigSchema)(value, { onExcessProperty: 'error' }).pipe(
    Effect.result,
    Effect.runSync,
  )._tag;

bunTest.test('config accepts only absolute reviewed module paths', () => {
  bunTest
    .expect(decode({ inlineImports: { reviewedModules: ['/srv/example/helper.ts'] } }))
    .toBe('Success');
  bunTest.expect(decode({ inlineImports: { reviewedModules: ['./helper.ts'] } })).toBe('Failure');
  bunTest.expect(decode({ inlineImports: { reviewed: [] } })).toBe('Failure');
});
