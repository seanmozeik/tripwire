import * as bunTest from 'bun:test';

import { decide, decideBash } from '../../../src/dispatch';

const cwd = '/tripwire-policy-fixture';
const bun = "bun -e 'console.log(1)'";

const parallel = (commands: readonly string[]) =>
  decide({
    hook_event_name: 'PreToolUse',
    tool_name: 'functions.exec',
    cwd,
    tool_input: `await Promise.all(${JSON.stringify(commands)}.map(cmd => tools.exec_command({cmd})))`,
  });

const readOnly = [
  "node -e 'console.log(1)'",
  'node -p \'require("fs").readFileSync("readme.md","utf8")\'',
  'node -e \'process.chdir("/tmp"); console.log(process.cwd())\'',
  'python3 -c \'import json; print(json.loads("1"))\'',
  'python3 -c \'print(open("notes").read())\'',
  'python3 - <<\'PY\'\nprint("hello")\nPY',
  "bun -e 'console.log(123)'",
  "node -e 'console.log(1)' >/dev/null",
  "node -e 'console.log(1)' 2>&1",
];

const possibleWrites = [
  'node -e \'require("fs").writeFileSync("notes","x")\'',
  'node -e \'require("fs").appendFileSync("bunfig.toml","x")\'',
  'node -e \'require("child_process").execSync("pwd")\'',
  'node -e \'require("fs").readFileSync(".env")\'',
  'node -e \'import("./unavailable.mjs")\'',
  'node script.js',
  "node --cpu-prof -e 'console.log(1)'",
  "node -e 'console.log(1)' > bunfig.toml",
  'python3 -c \'open("notes", "w").close()\'',
  'python3 -c \'open("notes", "a").write("x")\'',
  'python3 -c \'import os; os.system("echo hi")\'',
  "python3 -c 'import sys; print(sys.argv)' >> notes",
  'python3 script.py',
  "python3 -c 'import unverified'",
  'unknown-command',
];

bunTest.test.each(readOnly)('a checked read can precede inline Bun %s', (first) => {
  const d = decideBash(`${first}\n${bun}`, {}, { cwd });
  bunTest.expect(d.kind, d.message).toBe('allow');
  bunTest.expect(parallel([first, bun]).kind).toBe('allow');
  bunTest.expect(parallel([bun, first]).kind).toBe('allow');
});

bunTest.test.each(possibleWrites)(
  'a possible writer still conflicts with inline Bun %s',
  (first) => {
    bunTest.expect(decideBash(`${first}\n${bun}`, {}, { cwd }).kind).toBe('deny');
    bunTest.expect(parallel([first, bun]).kind).toBe('deny');
    bunTest.expect(parallel([bun, first]).kind).toBe('deny');
  },
);

bunTest.test('a later writer is not hidden among repeated reads', () => {
  const first = "node -e 'console.log(1)'";
  const writes = 'node -e \'require("fs").writeFileSync("note", "x")\'';
  bunTest.expect(parallel([first, bun, first, writes]).kind).toBe('deny');
  bunTest.expect(decideBash([first, writes, first, bun].join('; '), {}, { cwd }).kind).toBe('deny');
});

bunTest.test('read proofs do not suppress read protection or later checks', () => {
  const script = 'node -e \'require("fs").readFileSync(".env")\'';
  bunTest.expect(parallel([bun, script]).kind).toBe('deny');
  bunTest.expect(parallel([script, bun]).kind).toBe('deny');
  bunTest.expect(parallel([bun, 'git reset --hard']).kind).toBe('deny');
});

bunTest.test('a later pipeline or background writer can run before startup', () => {
  const writer = 'node -e \'require("fs").writeFileSync("bunfig.toml","x")\'';
  bunTest.expect(decideBash(`${bun} | ${writer}`, {}, { cwd }).kind).toBe('deny');
  bunTest.expect(decideBash(`${bun} & ${writer}`, {}, { cwd }).kind).toBe('deny');
  bunTest
    .expect(decideBash(`${bun} | node -e 'console.log("hello")'`, {}, { cwd }).kind)
    .toBe('allow');
});

bunTest.test.each([
  'rg -n "argv|commands" src/lib/{analyze.ts,carriers.ts,values.ts} | head -56',
  'rg --files src/**/*.ts',
  'rg --files ./src/* tests/a*.ts',
  'fd -t f needle src/{one,two}',
])('fixed path prefixes keep search operands separate from flags %#', (prefix) => {
  const command = `${prefix}; bun -e 'console.log(Bun.argv,process.argv,Bun.argv===process.argv)'`;
  const result = decideBash(command, {}, { cwd });
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest
    .expect(decideBash(`${prefix}; bun -e 'await Bun.file(".env").text()'`, {}, { cwd }).kind)
    .toBe('deny');
});

bunTest.test.each([
  'rg -z needle src/**',
  'rg --pre example needle src/{a,b}',
  'rg --files *.ts',
  'rg --files {-z,src/a}',
  'rg --files src/$FLAGS',
  'fd --exec name {} src/{a,b}',
  'fd -x name src/*',
])('an option or unknown expansion can still start another program %#', (prefix) => {
  bunTest.expect(decideBash(`${prefix}; bun -e 'console.log(1)'`, {}, { cwd }).kind).toBe('deny');
});

bunTest.test('raw Bun argument indexes cannot supply file or process targets', () => {
  for (const code of ['await Bun.file(Bun.argv[1]).text()', 'Bun.spawnSync([Bun.argv[2]])']) {
    bunTest.expect(decideBash(`bun -e '${code}' -- example.txt`, {}, { cwd }).kind).toBe('deny');
  }
});
