import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

const dollar = '$';

const quote = (source: string): string => `'${source.replaceAll("'", String.raw`'\''`)}'`;

const decide = (runner: string, source: string) =>
  decideBash(`${runner} ${quote(source)}`, {}, { cwd: '/tripwire-policy-fixture' }).kind;

bunTest.test.each([
  ['node -p', "require.resolve('example-pkg/package.json')"],
  ['node -p', 'process.version'],
  ['node -p', 'process.versions.node + process.arch'],
  ['node -p', 'process.env.HOME !== undefined'],
  ['node -e', 'const k = "HOME"; console.log(process.env[k.toUpperCase()])'],
  ['node -p', 'Boolean(process.env.CI)'],
  ['node -p', 'Intl.DateTimeFormat().resolvedOptions().timeZone'],
  ['node -p', 'new Intl.DateTimeFormat("en").resolvedOptions().timeZone'],
  ['node -p', '[1, 2, 3].at(-1)'],
  ['node -p', 'JSON.stringify({ ...{ a: 1 }, b: [...[1, 2]] })'],
  ['node -e', `const o = { a: { b: 2 } }; console.log(\`n=${dollar}{o?.a?.b}\`)`],
  ['node -e', 'console.log(require("crypto").createHash("sha256").update("abc").digest("hex"))'],
  ['node -e', 'console.log(process.argv.slice(2).concat(["x"]).join(","))'],
  ['node -e', 'console.log(String(7).padStart(3, "0"), "ab".repeat(2))'],
  [
    'node -e',
    '(async () => { const s = require("fs").readFileSync("/tripwire-policy-fixture/a.txt", "utf8"); console.log(s.length); })()',
  ],
  [
    'node -e',
    'console.log(JSON.parse(require("fs").readFileSync("/tripwire-policy-fixture/data.json", "utf8")).name)',
  ],
  ['bun -e', 'console.log(await Bun.file("/tripwire-policy-fixture/data.json").json())'],
  ['bun -e', 'console.log((await Bun.file("/tripwire-policy-fixture/notes.txt").text()).length)'],
])('pure read stays allowed: %s %s', (runner, source) => {
  bunTest.expect(decide(runner, source)).toBe('allow');
});

bunTest.test.each([
  ['node -p', 'process.env.API_TOKEN'],
  ['node -p', 'process.env["GITHUB_TOKEN"]'],
  ['node -p', 'process.env.AWS_SECRET_ACCESS_KEY'],
  ['node -p', 'process.env.DATABASE_URL'],
  ['node -e', 'const k = "api_token"; console.log(process.env[k.toUpperCase()])'],
  ['node -e', 'const k = process.argv[1]; console.log(process.env[k.toUpperCase()])'],
  ['node -p', 'process.env.PATH = "/tripwire-policy-fixture/bin"'],
  ['node -e', 'console.log(require("fs").readFileSync("/tripwire-policy-fixture/.env", "utf8"))'],
  ['bun -e', 'console.log(await Bun.file("/tripwire-policy-fixture/.env").text())'],
  ['bun -e', 'console.log(await Bun.file(process.argv[1]).text())'],
  ['node -p', `require("fs").readFileSync(\`${dollar}{process.env.HOME}/.ssh/id_rsa\`, "utf8")`],
])('credential or computed read stays blocked: %s %s', (runner, source) => {
  bunTest.expect(decide(runner, source)).toBe('deny');
});
