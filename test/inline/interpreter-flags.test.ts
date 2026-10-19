import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';
import { analyzeCode } from '../../src/lib/code/analyze';

const cwd = '/tripwire-policy-fixture';
const decide = (command: string): string => decideBash(command, {}, { cwd }).kind;

bunTest.test.each([
  'node --test $(echo --require=/tmp/evil.js)',
  'node --test $(git diff --name-only)',
  'node --test --test-reporter-destination=$X',
  'node --test --test-reporter-destination="$X"',
  'node --test --diagnostic-dir="$F"',
  'node --test --cpu-prof-dir="$F"',
  'node --test --redirect-warnings="$F"',
  'node --test --tls-keylog="$F"',
  'node --test --env-file="$F"',
  'node --test --require="$F"',
  'node --test --require "$F"',
  'node --test --import $F',
  'node --test "$F" --require ./evil.js',
  'node --test "$F" -r ./evil.js',
  'node --test "$@"',
  'node --test $@',
  'tsx --test "$F"',
  'tsx --test $(ls)',
  'bun --test "$F"',
  'mise exec -- node --test $(echo --require=/tmp/evil.js)',
  'mise exec -- node --test "$F"',
  'node --test ./$F.js --require ./evil.js',
])('computed words after --test cannot become flags: %s', (command) => {
  bunTest.expect(decide(command), command).toBe('deny');
});

bunTest.test.each([
  'node --test -- $(git diff --name-only)',
  'node --test -- "$F"',
  'node --test -- "$@"',
  'tsx --test -- $(git diff --name-only)',
  'node --test ./test/$NAME.test.js',
  'node --test test/$NAME.test.js',
  'node --test --test-concurrency=2 -- "$F"',
  'node --test --test-name-pattern "$P" -- "$F"',
  'xargs tsx --test -- < list',
  'node --test',
  'node --test test/a.test.js test/b.test.js',
  'mise exec -- node --test -- $(ls)',
])('trailing operands after a literal -- stay allowed: %s', (command) => {
  bunTest.expect(decide(command), command).toBe('allow');
});

bunTest.test.each([
  'node --trace-event-file-pattern=.env --trace-events-enabled script.js',
  'node --cpu-prof --cpu-prof-dir=.ssh script.js',
  'node --cpu-prof-name=id_rsa script.js',
  'node --heap-prof-dir=/Users/example/.ssh script.js',
  'node --redirect-warnings=.env script.js',
  'node --redirect-warnings .env script.js',
  'node --report-filename=secrets.json script.js',
  'node --report-directory=.ssh script.js',
  'node --tls-keylog=server.pem script.js',
  'node --snapshot-blob=.dev.vars --build-snapshot entry.js',
  'node --diagnostic-dir=.ssh script.js',
  'node --test --test-reporter-destination=.env',
  'node --test --test-reporter-destination .env',
  'tsx --redirect-warnings=.env script.ts',
  'bun --cpu-prof-dir=.ssh script.ts',
  'node --build-snapshot entry.js',
  'node --experimental-sea-config=sea.json',
  'deno test --coverage=.ssh',
  'deno test --lock=.env',
  'node --title="$X" script.js',
])('output-file flags are checked as write targets: %s', (command) => {
  bunTest.expect(decide(command), command).toBe('deny');
});

bunTest.test.each([
  'node --cpu-prof --cpu-prof-dir=./profiles script.js',
  'node --redirect-warnings=./warnings.log script.js',
  'node --test --test-reporter=spec --test-reporter-destination=stdout',
  'node --test --test-reporter-destination=./report.txt',
  'node --report-directory=./reports script.js',
  'node --title=example script.js',
  'node --test --test-reporter-destination /protected',
  'deno test --coverage=./coverage',
])('ordinary output paths stay allowed: %s', (command) => {
  bunTest.expect(decide(command), command).toBe('allow');
});

bunTest.test.each([
  "bun --config=./evil.toml -e 'console.log(1)'",
  "bun -c ./evil.toml -e 'console.log(1)'",
  "bun --config ./evil.toml -e 'console.log(1)'",
  "bun --tsconfig-override=./evil.json -e 'console.log(1)'",
  "bun --env-file=./evil.env -e 'console.log(1)'",
  "bun --preload ./evil.ts -e 'console.log(1)'",
  "bun --require ./evil.ts -e 'console.log(1)'",
  "bun --import ./evil.ts -e 'console.log(1)'",
  "printf 'x' > bunfig.toml; bun -e 'console.log(1)'",
  "cp ../evil.toml bunfig.toml && bun -e 'console.log(1)'",
  `python3 -c 'open("bunfig.toml","w").write("x")'; bun -e 'console.log(1)'`,
  "git checkout other; bun -e 'console.log(1)'",
])('bun inline source cannot load configuration or code: %s', (command) => {
  bunTest.expect(decide(command), command).toBe('deny');
});

bunTest.test.each([
  "bun -e 'console.log(1)'",
  "ls; bun -e 'console.log(1)'",
  "bun -e 'console.log(1)' > /dev/null",
  'bun --config=./bunfig.toml run check',
])('bun inline source without configuration stays allowed: %s', (command) => {
  bunTest.expect(decide(command), command).toBe('allow');
});

bunTest.test.each([
  "deno eval -A -p 'process.env'",
  "deno eval --allow-env -p 'process.env'",
  "deno eval --allow-all -p 'process.env'",
  "deno eval -A 'while(true){}'",
  'deno eval -A \'Deno.symlinkSync("a", "b")\'',
  "deno eval --allow-write=/Users/example/.ssh 'console.log(1)'",
  "deno eval --allow-write 'console.log(1)'",
  "deno eval --allow-run=sh 'console.log(1)'",
  "deno eval --allow-net 'console.log(1)'",
  "deno eval --allow-ffi 'console.log(1)'",
  "deno eval --allow-sys 'console.log(1)'",
  'deno eval --allow-read="$X" \'console.log(1)\'',
  "deno eval --allow-read=/Users/example/.env 'console.log(1)'",
  "deno eval -p 'Deno.env.toObject()'",
])('deno eval refuses broad permissions: %s', (command) => {
  bunTest.expect(decide(command), command).toBe('deny');
});

bunTest.test.each([
  "deno eval 'console.log(1)'",
  "deno eval --allow-read 'console.log(1)'",
  "deno eval --allow-read=./data 'console.log(1)'",
  "deno eval --deny-net --no-check -p 'Deno.version.deno'",
])('deno eval without risky permissions stays allowed: %s', (command) => {
  bunTest.expect(decide(command), command).toBe('allow');
});

const gap = (source: string, language: 'javascript' | 'typescript' = 'javascript'): boolean =>
  analyzeCode(language, source, [], cwd).gap !== null;

bunTest.test.each([
  'process.env',
  'console.log(process.env)',
  'console.log(JSON.stringify(process.env))',
  'console.log(Object.entries(process.env))',
  'console.log(Object.keys(process.env))',
  'console.log(Object.keys(process.env).map((k) => process.env[k]))',
  'console.log({ ...process.env })',
  'const e = process.env; console.log(e)',
  'const { env } = process; console.log(env)',
  'console.log(Object.fromEntries(Object.entries(process.env)))',
  'for (const [k, v] of Object.entries(process.env)) console.log(v)',
  'const x = { a: process.env }; console.log(x)',
  'const f = (o) => o; console.log(f(process.env))',
  '(() => process.env)()',
  ['console.log(`$', '{process.env}`)'].join(''),
  'Bun.env',
  'console.log(Bun.env)',
  'console.log(process.env.GH_TOKEN)',
  'console.log(Bun.env.GH_TOKEN)',
  'console.log(process.env[name])',
  'console.log("GH_TOKEN" in process.env)',
])('the whole environment object or a credential read is refused: %s', (source) => {
  bunTest.expect(gap(source), source).toBe(true);
});

bunTest.test.each([
  'console.log(process.env.HOME)',
  'console.log(process.env["USER"])',
  'console.log(process.env.NODE_ENV)',
  'console.log("HOME" in process.env)',
  'console.log(process.env.HOME !== undefined)',
  'const e = process.env; console.log(e.PATH)',
  'const { HOME } = process.env; console.log(HOME)',
  'console.log(Bun.env.HOME)',
])('named reads of ordinary variables stay allowed: %s', (source) => {
  bunTest.expect(gap(source), source).toBe(false);
});

bunTest.test.each([
  "node -p 'process.env'",
  "node -p 'JSON.stringify(process.env)'",
  "node -p 'Object.entries(process.env)'",
  "node -e 'console.log({...process.env})'",
  "bun -p 'Bun.env'",
  "deno eval 'process.env'",
])('inline environment dumps are denied end to end: %s', (command) => {
  bunTest.expect(decide(command), command).toBe('deny');
});

bunTest.test('node -p of a named ordinary variable stays allowed', () => {
  bunTest.expect(decide("node -p 'process.env.HOME'")).toBe('allow');
});
