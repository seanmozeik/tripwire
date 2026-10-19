import * as bunTest from 'bun:test';
import { readFileSync } from 'node:fs';

import { decideBash } from '../../src/dispatch';
import { optionKind } from '../../src/lib/code/interpreter/options';

const cwd = '/tripwire-policy-fixture';
const decide = (command: string): string => decideBash(command, {}, { cwd }).kind;

const fixture = (name: string): string =>
  readFileSync(new URL(`../fixtures/interpreter-help/${name}`, import.meta.url), 'utf8');

const DANGEROUS = String.raw`'require("fs").writeFileSync(".env","x")'`;
const PYTHON_DANGEROUS = String.raw`'open(".env","w").write("x")'`;

// Every option that takes a separate value must hand its value to the option reader, so the code
// after it is still read as inline source.
bunTest.test.each([
  'node --max-old-space-size 4096 -e',
  'node --foo -e',
  'node --stack-size 1000 -e',
  'node --disable-warning x -e',
  'node --dns-result-order verbatim -e',
  'node --unhandled-rejections strict -e',
  'node --inspect-port 9230 -e',
  'node --secure-heap 1 -e',
  'node --trace-event-categories v8 -e',
  'node --localstorage-file x -e',
  'node --conditions dev -p',
  'node --input-type module -e',
  'node --max-old-space-size 4096 --stack-size 10 --no-warnings -e',
  'node --max-old-space-size 4096 -pe',
  'node x -e',
  'bun --port 3000 -e',
  'bun --define A:1 -p',
  'bun --user-agent agent -e',
  'bun --extension-order .ts -e',
  'bun --drop console -e',
  'bun --jsx-runtime classic -e',
  'bun --jsx-factory h -e',
  'bun --install fallback -e',
  'bun --inspect x -e',
  'bun --inspect -e',
  'bun --console-depth 5 -e',
  'bun -d A:1 -e',
  'bun -l .js:jsx -e',
  'tsx --tsconfig tsconfig.json -e',
  'tsx --ignore x -e',
  'tsx --inspect x -e',
  'ts-node --project t.json -e',
  'npm exec tsx -- -e',
  'deno x tsx -e',
])('a flag value cannot hide inline code: %s', (prefix) => {
  bunTest.expect(decide(`${prefix} ${DANGEROUS}`), prefix).toBe('deny');
  bunTest.expect(decide(`${prefix} 'console.log(1)'`), prefix).toBe('allow');
});

// An option the table does not know could own the next word, so the call is refused unless the
// word is clearly a script file.
bunTest.test.each(['node --foo bar -e', 'bun --unknown-flag value -e', 'tsx --foo bar -e'])(
  'an unknown flag denies instead of guessing: %s',
  (prefix) => {
    bunTest.expect(decide(`${prefix} ${DANGEROUS}`), prefix).toBe('deny');
    bunTest.expect(decide(`${prefix} 'console.log(1)'`), prefix).toBe('deny');
  },
);

bunTest.test.each([
  'node --run verify',
  'node --run=verify',
  'node --experimental-transform-types --no-warnings bench/run.ts',
  'node --experimental-strip-types script.ts',
  'node --experimental-some-new-switch script.js',
  'node --no-experimental-fetch script.js',
  'node --some-new-switch --no-warnings script.js',
  'mise exec -- node --experimental-transform-types --no-warnings bench/run.ts --sizes 5',
])('release drift and package script runs stay allowed: %s', (command) => {
  bunTest.expect(decide(command), command).toBe('allow');
});

bunTest.test('an unknown flag before a script path stays allowed', () => {
  bunTest.expect(decide('node --some-future-flag script.js')).toBe('allow');
  bunTest.expect(decide('bun --some-future-flag=1 -e "console.log(1)"')).toBe('allow');
});

bunTest.test.each([
  'python3 --check-hash-based-pycs always -c',
  'python3 -W error -c',
  'python3 -Werror -c',
  'python3 -X dev -c',
  'python3 -X importtime -c',
  'python3 -Bc',
  'python3 -uBc',
  'python3 -B -u -c',
  'python3 -Xdev -c',
  'python3 --unknown value -c',
])('python option clusters and values do not hide -c: %s', (prefix) => {
  if (prefix.includes('--unknown')) {
    bunTest.expect(decide(`${prefix} ${PYTHON_DANGEROUS}`)).toBe('deny');

    return;
  }

  bunTest.expect(decide(`${prefix} ${PYTHON_DANGEROUS}`), prefix).toBe('deny');
  bunTest.expect(decide(`${prefix} 'print(1)'`), prefix).toBe('allow');
});

bunTest.test.each([
  "deno eval --import-map=x 'console.log(1)'",
  "deno eval --allow-write 'console.log(1)'",
  "deno --seed 5 eval 'console.log(1)'",
  "deno -A eval 'console.log(1)'",
  'deno --unstable-kv eval \'Deno.writeTextFileSync(".env","x")\'',
  "deno repl --eval 'console.log(1)' --allow-all",
  'deno repl',
  'deno run -',
  'bun repl',
  'node -i',
  'python3 -i',
  'python3 -ic "print(1)"',
])('deno, repl, and interactive forms stay denied: %s', (command) => {
  bunTest.expect(decide(command), command).toBe('deny');
});

bunTest.test.each([
  'node --max-old-space-size 4096 script.js',
  'node --max-old-space-size=4096 script.js',
  'node --stack-size 1000 ./scripts/build.mjs --flag',
  'node --require ./setup.js script.js',
  'node --expose-gc -e "console.log(typeof gc)"',
  'node --no-warnings -pe "1+1"',
  'node --inspect server.js',
  'node --inspect-brk app.js',
  'node inspect app.js',
  'node bin/cli --foo',
  'node -v',
  'node --version',
  'node --help',
  'python3 -W ignore script.py',
  'python3 -X dev script.py',
  'python3 -m json.tool data.json',
  'python3 -m pytest -x',
  'python3 --version',
  'bun --port 3000 server.ts',
  'bun --inspect app.ts',
  'bun --watch app.ts',
  'bun --smol run dev',
  'bun test --timeout 30',
  'bun run dev',
  'bun install',
  'bun add -d typescript',
  'bun build ./a.ts --outdir dist',
  'tsx watch src/index.ts',
  'tsx --tsconfig t.json app.ts',
  'tsx script.ts --foo',
  'deno run script.ts',
  'deno run -A script.ts',
  'deno test',
  'deno --version',
  'deno eval -p "1+1"',
  'deno eval --ext=ts "console.log(1)"',
  "deno repl --eval 'console.log(1)'",
])('ordinary runner invocations stay allowed: %s', (command) => {
  bunTest.expect(decide(command), command).toBe('allow');
});

// The tables come from the interpreters' own help output. If a documented value flag were ever
// missing, a dangerous source after it would be hidden, so every documented flag is checked.
bunTest.test('the node table lists every value flag in node --help', () => {
  const missing: string[] = [];

  for (const line of fixture('node-help.txt').split('\n')) {
    const match = /^ {2}(?<names>(?:-\w, )?--?[\w-]+)(?:=\.\.\.| <)/u.exec(line);

    for (const name of match?.groups?.['names']?.split(', ') ?? []) {
      if (optionKind('node', name) !== 'value') {
        missing.push(name);
      }
    }
  }

  bunTest.expect(missing).toEqual([]);
});

bunTest.test('the node table lists every string and number option of V8', () => {
  const missing: string[] = [];

  for (const line of fixture('node-v8.txt').split('\n')) {
    const match = /^(?<flag>--[\w-]+) (?<type>\w+)$/u.exec(line);

    const flag = match?.groups?.['flag'] ?? '';

    if (flag !== '' && match?.groups?.['type'] !== 'bool' && optionKind('node', flag) !== 'value') {
      missing.push(flag);
    }
  }

  bunTest.expect(missing).toEqual([]);
});

bunTest.test('the bun table lists every value flag in bun --help', () => {
  const missing: string[] = [];

  for (const line of fixture('bun-help.txt').split('\n')) {
    const match = /^ {2,6}(?<names>(?:-\w, )?--?[\w-]+)=<val>/u.exec(line);

    for (const name of match?.groups?.['names']?.split(', ') ?? []) {
      if (optionKind('bun', name) !== 'value') {
        missing.push(name);
      }
    }
  }

  bunTest.expect(missing).toEqual([]);
});
