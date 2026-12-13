import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decideBash } from '../../src/dispatch';

const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'tripwire-literal-')));

const file = (name: string, source: string): void => {
  writeFileSync(path.join(root, name), source);
};

const cmd = (source: string, runner = 'node'): string => `${runner} - <<'CODE'\n${source}\nCODE`;

const decide = (source: string, runner = 'node') =>
  decideBash(cmd(source, runner), {}, { cwd: root }).kind;

bunTest.beforeAll(() => {
  mkdirSync(path.join(root, 'sub'));
  file(
    'config.mjs',
    'const size = -2; export const options = { size, enabled: true, nested: [false, 3, "value", null] }; export default options;',
  );
  file('more.ts', 'export const flags = ["a", "b"] as const;');
  file('other.js', 'const name = `ok`; export { name, name as default };');
  file('code.mjs', 'export default () => 42;');
  file('data.json', '{"version": 1}');
  file('sub/shadow.json', '{}');
  file('.env.local.mjs', 'export const data = "example"');
  symlinkSync(path.join(root, 'code.mjs'), path.join(root, 'shadow.json'));
  symlinkSync(path.join(root, 'code.mjs'), path.join(root, 'sub/data.json'));
  symlinkSync(path.join(root, 'config.mjs'), path.join(root, 'link.mjs'));
  symlinkSync(root, path.join(root, 'sub', 'linked'));
});

bunTest.afterAll(() => {
  rmSync(root, { force: true, recursive: true });
});

bunTest.test.each([
  'import config, {options as item} from "./config.mjs"; console.log(item.size, config.enabled)',
  'import * as scope from "./config.mjs"; console.log(scope.options.nested)',
  'import("./config.mjs").then(m => console.log(JSON.stringify(m.default)))',
  'const file="./other.js"; const m=await import(file); console.log(m.name)',
  'const file=process.argv[1] ? "./config.mjs" : "./other.js"; console.log((await import(file)).default)',
  'const f="node:"+"path"; console.log((await import(f)).basename("note.md"))',
  'const fs=await import(process.argv[1] ? "fs" : "node:fs"); console.log(fs.readFileSync("ok.txt"))',
  'console.log(require("./config.mjs").options.nested)',
  'console.log(require("./data.json").version)',
  'process.chdir("sub");console.log(require("./data.json").version)',
  'process.chdir("sub");console.log((await import("./config.mjs")).default)',
])('checks a data import without a pin %s', (source) => {
  bunTest.expect(decide(source)).toBe('allow');
});

bunTest.test('inspects TypeScript as const data and JSON imports', () => {
  bunTest
    .expect(decide('import {flags} from "./more.ts"; console.log(flags.join(","))', 'bun'))
    .toBe('allow');
  bunTest
    .expect(decide('import info from "./data.json"; console.log(info.version)', 'bun'))
    .toBe('allow');
});

bunTest.test.each([
  'process.chdir("sub"); console.log(require("./shadow.json"))',
  'import data from "./link.mjs"; console.log(data)',
  'import "./sub/linked/config.mjs"',
  'import "./.env.local.mjs"',
  'import "./code.mjs"',
  'const m = await import("./config.mjs"); m.default()',
  'import {options} from "./config.mjs"; require("fs").readFileSync(options.nested[0])',
  'const c = require("./config.mjs"); require("child_process").execSync(c.options.command)',
  'import("./config.mjs").then(m => require("fs").readFileSync(".env"))',
  'const f=process.argv[1] ? "./config.mjs" : "./code.mjs"; await import(f)',
  'await import(require("fs").readFileSync("module.txt","utf8"))',
  'const f=process.platform === "test" ? "./config.mjs" : "./code.mjs"; await import(f)',
  'await import(process.argv[1] ? "node:path" : "missing-package")',
  'await import("./config.mjs#fragment")',
  'await import("./config.mjs?cache=1")',
  'await import("./%63onfig.mjs")',
  'await import("./sub/linked/../config.mjs")',
  'require("fs").writeFileSync("config.mjs", "x"); await import("./config.mjs")',
  'import "./config.mjs"; require("child_process").execSync("pwd")',
])('keeps module and caller effects separate %s', (source) => {
  bunTest.expect(decide(source)).toBe('deny');
});

bunTest.test.each([
  'export default {get value() { return 1 }}',
  'export default {f(){return 1}}',
  'export const c = { ["item"]: 1 }',
  'export default {__proto__: {}}',
  'export default { "x": require("fs").readFileSync(".env") }',
  `export const x = \`a\${danger()}\``,
  'export default () => "data"',
  'export default [unknown]',
  'export const x = { ...unknown }',
  'export default { x };',
  'export { default } from "./code.mjs"',
  'import "./code.mjs"; export const x=1',
  'export const x=1; globalThis.flag=true',
  'export const x = 1, y = call()',
  'export default [1, 2; ',
])('checks every node of a local module %s', (source) => {
  file('sample.mjs', source);
  bunTest.expect(decide('import "./sample.mjs"')).toBe('deny');
});

bunTest.test('checks the current file on every decision and preserves explicit pins', () => {
  file('sample.mjs', 'export default "ok"');
  const load = 'import "./sample.mjs"';
  bunTest.expect(decide(load)).toBe('allow');

  const config = {
    inlineImports: {
      reviewedModules: [{ path: path.join(root, 'sample.mjs'), sha256: '0'.repeat(64) }],
    },
  };

  bunTest.expect(decideBash(cmd(load), config, { cwd: root }).kind).toBe('deny');
  bunTest
    .expect(decideBash(`printf x > sample.mjs; ${cmd(load)}`, {}, { cwd: root }).kind)
    .toBe('deny');
  file('sample.mjs', 'export const value = fn()');
  bunTest.expect(decide(load)).toBe('deny');
});

bunTest.test('bounds distinct module count and total bytes per inline program', () => {
  const sources = Array.from({ length: 17 }, (_, i) => {
    const name = `data-${String(i)}.mjs`;
    file(name, 'export default true');

    return `import "./${name}";`;
  });

  bunTest.expect(decide(sources.slice(0, 16).join(''))).toBe('allow');
  bunTest.expect(decide(sources.join(''))).toBe('deny');
  file('large.mjs', `export default "${'x'.repeat(33_000)}"`);
  file('second.mjs', `export default "${'y'.repeat(33_000)}"`);
  bunTest.expect(decide('import "./large.mjs"; import "./large.mjs"')).toBe('allow');
  bunTest.expect(decide('import "./large.mjs"; import "./second.mjs"')).toBe('deny');
});
