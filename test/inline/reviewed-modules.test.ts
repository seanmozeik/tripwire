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

type Entry = string | { readonly path: string; readonly sha256: string };

const digest = (file: string): string =>
  createHash('sha256').update(readFileSync(file)).digest('hex');

const decideWith = (command: string, reviewed: readonly Entry[] = [helper]) =>
  decideBash(command, { inlineImports: { reviewedModules: reviewed } }, { cwd: root });

const decide = (
  source: string,
  runner = 'bun',
  reviewed: readonly Entry[] = [{ path: helper, sha256: digest(helper) }],
) => decideWith(`${runner} -e ${quote(source)}`, reviewed).kind;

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

bunTest.test('promise callbacks preserve import policy and inspect further effects', () => {
  const read = 'import("./tools/helper.ts").then(m=>console.log(m.run("example")))';
  bunTest.expect(decide(read)).toBe('allow');
  bunTest.expect(decide(read, 'bun', [])).toBe('deny');
  bunTest
    .expect(
      decide('import("./tools/helper.ts").then(m=>m.run(require("fs").readFileSync(".env")))'),
    )
    .toBe('deny');
  bunTest.expect(decide('import("./tools/helper.ts").then(m=>m.run(()=>1))')).toBe('deny');
});

bunTest.test('a symbolic link never matches, as the import path or as the listed entry', () => {
  bunTest.expect(decide('import "./tools/alias.ts"', 'bun', [link])).toBe('deny');
  bunTest.expect(decide('import "./tools/unlisted.ts"', 'bun', [link])).toBe('deny');
  bunTest.expect(decide('import "./tools/helper.ts"', 'bun', [link])).toBe('deny');
  bunTest.expect(decide('import "./tools/alias.ts"', 'bun', [other])).toBe('deny');
});

bunTest.test('a path-only entry warns that the file can be replaced', () => {
  const decision = decideWith(`bun -e ${quote('import "./tools/helper.ts"')}`);
  bunTest.expect(decision.kind).toBe('warn');
  bunTest.expect(decision.message).toContain(digest(helper));
});

bunTest.test('a pinned entry verifies the sha256 of the file', () => {
  const pinned = { path: helper, sha256: digest(helper) };
  bunTest.expect(decide('import "./tools/helper.ts"', 'bun', [pinned])).toBe('allow');
  bunTest.expect(decide('import "./tools/helper.ts"', 'node', [pinned])).toBe('allow');
  bunTest
    .expect(decide('import "./tools/helper.ts"', 'bun', [{ path: helper, sha256: digest(other) }]))
    .toBe('deny');
  bunTest
    .expect(
      decide('import "./tools/unlisted.ts"', 'bun', [{ path: helper, sha256: digest(helper) }]),
    )
    .toBe('deny');
});

bunTest.test('a replaced file fails its pin', () => {
  const file = path.join(root, 'tools', 'replaced.ts');
  writeFileSync(file, 'export const run = () => 1;\n');
  const pinned = { path: file, sha256: digest(file) };
  bunTest.expect(decide('import "./tools/replaced.ts"', 'bun', [pinned])).toBe('allow');
  writeFileSync(file, 'export const run = () => 666;\n');
  bunTest.expect(decide('import "./tools/replaced.ts"', 'bun', [pinned])).toBe('deny');
});

bunTest.test.each([
  'cp other/evil.ts tools/helper.ts && bun -e IMPORT',
  'ln -sf other/evil.ts tools/helper.ts && bun -e IMPORT',
  "printf 'x' > tools/helper.ts && bun -e IMPORT",
  "printf 'x' | tee tools/helper.ts; bun -e IMPORT",
  'mv other/evil.ts tools/helper.ts; bun -e IMPORT',
  'mv other tools; bun -e IMPORT',
  'rm tools/helper.ts; bun -e IMPORT',
  'truncate -s 0 tools/helper.ts; bun -e IMPORT',
  'sed -i s/a/b/ tools/helper.ts; bun -e IMPORT',
  'git checkout other; bun -e IMPORT',
  `python3 -c 'open("tools/helper.ts","w").write("x")'; bun -e IMPORT`,
  `node -e 'require("fs").writeFileSync("tools/helper.ts","x")'; bun -e IMPORT`,
])('an earlier write blocks a pinned import: %s', (template) => {
  const pinned = { path: helper, sha256: digest(helper) };
  const command = template.replace('IMPORT', quote('import "./tools/helper.ts"'));
  bunTest.expect(decideWith(command, [pinned]).kind).toBe('deny');
  bunTest.expect(decideWith(command, [helper]).kind).toBe('deny');
});

bunTest.test('a write in the same source blocks the import', () => {
  const pinned = { path: helper, sha256: digest(helper) };

  bunTest
    .expect(
      decide(
        'require("fs").writeFileSync("tools/helper.ts", "x"); await import("./tools/helper.ts")',
        'bun',
        [pinned],
      ),
    )
    .toBe('deny');
});

bunTest.test('read-only earlier commands and redirects to null keep the import allowed', () => {
  const pinned = { path: helper, sha256: digest(helper) };
  const run = `bun -e ${quote('import "./tools/helper.ts"')}`;
  bunTest.expect(decideWith(`ls tools; pwd; ${run}`, [pinned]).kind).toBe('allow');
  bunTest.expect(decideWith(`${run} > /dev/null 2>&1`, [pinned]).kind).toBe('allow');
  bunTest.expect(decideWith(`${run} 2>&1`, [pinned]).kind).toBe('allow');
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

bunTest.test('config accepts pinned reviewed modules with a strict schema', () => {
  const sha256 = 'a'.repeat(64);
  bunTest
    .expect(
      decode({ inlineImports: { reviewedModules: [{ path: '/srv/example/helper.ts', sha256 }] } }),
    )
    .toBe('Success');
  bunTest
    .expect(decode({ inlineImports: { reviewedModules: [{ path: '/srv/example/helper.ts' }] } }))
    .toBe('Failure');
  bunTest
    .expect(decode({ inlineImports: { reviewedModules: [{ path: './helper.ts', sha256 }] } }))
    .toBe('Failure');
  bunTest
    .expect(
      decode({
        inlineImports: { reviewedModules: [{ path: '/srv/example/helper.ts', sha256: 'ABC' }] },
      }),
    )
    .toBe('Failure');
  bunTest
    .expect(
      decode({
        inlineImports: {
          reviewedModules: [{ path: '/srv/example/helper.ts', sha256, extra: true }],
        },
      }),
    )
    .toBe('Failure');
});

bunTest.test('config accepts only absolute reviewed module paths', () => {
  bunTest
    .expect(decode({ inlineImports: { reviewedModules: ['/srv/example/helper.ts'] } }))
    .toBe('Success');
  bunTest.expect(decode({ inlineImports: { reviewedModules: ['./helper.ts'] } })).toBe('Failure');
  bunTest.expect(decode({ inlineImports: { reviewed: [] } })).toBe('Failure');
});
