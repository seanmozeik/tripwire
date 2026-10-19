import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

const quote = (source: string): string => `'${source.replaceAll("'", String.raw`'\''`)}'`;

bunTest.test.each([
  'python3 -c \'import sys; open(sys.argv[1],"w").write("example")\' report.txt',
  'node -e \'require("fs").writeFileSync(process.argv[1],"example")\' -- report.txt',
  'bun -e \'await Bun.write(process.argv[1],"example")\' report.txt',
])('binds interpreter argv: %s', (command) => {
  bunTest.expect(decideBash(command, {}, { cwd: '/tripwire-policy-fixture' }).kind).toBe('allow');
  bunTest
    .expect(
      decideBash(command.replace('report.txt', '.env'), {}, { cwd: '/tripwire-policy-fixture' })
        .kind,
    )
    .toBe('deny');
});

bunTest.test('stdin argument binding preserves policy targets', () => {
  bunTest
    .expect(
      decideBash(
        'python3 - report.txt <<\'PY\'\nimport sys\nopen(sys.argv[1],"w").write("example")\nPY',
        {},
        { cwd: '/tripwire-policy-fixture' },
      ).kind,
    )
    .toBe('allow');
  bunTest
    .expect(
      decideBash(
        'python3 - .env <<\'PY\'\nimport sys\nopen(sys.argv[1],"w").write("example")\nPY',
        {},
        { cwd: '/tripwire-policy-fixture' },
      ).kind,
    )
    .toBe('deny');
});

bunTest.test.each([
  [
    'python3 -c',
    'import os,subprocess\nenv=os.environ\nenv["PYTHONPATH"]="/srv/example"\nsubprocess.run(["python3","-c","print(1)"])',
  ],
  [
    'node -e',
    'const env=process.env; env.NODE_OPTIONS="--require /srv/example/payload.js"; require("child_process").execFileSync("node",["-e","console.log(1)"])',
  ],
])('environment aliases cannot change interpreter startup in %s', (runner, source) => {
  bunTest
    .expect(decideBash(`${runner} ${quote(source)}`, {}, { cwd: '/tripwire-policy-fixture' }).kind)
    .toBe('deny');
});

bunTest.test.each(['$VALUES', '"$@"', `"\${values[@]}"`])(
  'variable-width argv %s cannot shift a checked operand',
  (expansion) => {
    const source = 'import sys,os; os.remove(sys.argv[2])';
    bunTest
      .expect(
        decideBash(
          `python3 -c ${quote(source)} ${expansion} /tmp/example`,
          {},
          { cwd: '/tripwire-policy-fixture' },
        ).kind,
      )
      .toBe('deny');
  },
);

bunTest.test('quoted scalar argv can be printed without authorizing a path', () => {
  bunTest
    .expect(
      decideBash(
        'python3 -c \'import sys; print(sys.argv[1])\' "$VALUE"',
        {},
        { cwd: '/tripwire-policy-fixture' },
      ).kind,
    )
    .toBe('allow');
  bunTest
    .expect(
      decideBash(
        'python3 -c \'import sys,os; os.remove(sys.argv[1])\' "$VALUE"',
        {},
        { cwd: '/tripwire-policy-fixture' },
      ).kind,
    )
    .toBe('deny');
});

bunTest.test('unknown JavaScript argv cannot supply interpreter startup flags', () => {
  bunTest
    .expect(
      decideBash(
        'node -e \'console.log(1)\' "$OPTION" ./payload.js',
        {},
        { cwd: '/tripwire-policy-fixture' },
      ).kind,
    )
    .toBe('deny');
  bunTest
    .expect(
      decideBash(
        "bun -e 'console.log(1)' example --preload ./payload.js",
        {},
        { cwd: '/tripwire-policy-fixture' },
      ).kind,
    )
    .toBe('deny');
  bunTest
    .expect(
      decideBash(
        'node -e \'console.log(process.argv[1])\' -- "$VALUE"',
        {},
        { cwd: '/tripwire-policy-fixture' },
      ).kind,
    )
    .toBe('allow');
});

bunTest.test.each([
  'tsx --test -- $(git diff --name-only)',
  'xargs tsx --test -- < list',
  'node --test -- "$FILE"',
  'node --test ./tests/$FILE',
  'S=/tripwire-policy-fixture/pkg; node $S/script.mjs',
  'node ./scripts/$NAME.mjs',
])('program arguments may use substitutions: %s', (command) => {
  bunTest.expect(decideBash(command, {}, { cwd: '/tripwire-policy-fixture' }).kind).toBe('allow');
});

bunTest.test.each([
  'node $FLAGS',
  'node "$ENTRY"',
  "node --require $PRELOAD -e 'console.log(1)'",
  "node --import $PRELOAD -e 'console.log(1)'",
  'node -e "console.log($VALUE)"',
  "node -e 'console.log(1)' $(ls)",
  'tsx $(git diff --name-only)',
])('substitutions in source, flags, or interpreter position stay blocked: %s', (command) => {
  bunTest.expect(decideBash(command, {}, { cwd: '/tripwire-policy-fixture' }).kind).toBe('deny');
});

bunTest.test.each([
  "deno eval --ext=ts 'console.log(1)'",
  "deno eval -p 'Deno.version.deno'",
  "deno eval --no-check --allow-read=/tripwire-policy-fixture 'console.log(Deno.args)' example",
])('deno eval accepts output and permission options before the source: %s', (command) => {
  bunTest.expect(decideBash(command, {}, { cwd: '/tripwire-policy-fixture' }).kind).toBe('allow');
});

bunTest.test.each([
  "deno eval --import-map=map.json 'console.log(1)'",
  "deno eval --v8-flags=--example 'console.log(1)'",
  "deno eval --config=deno.json 'console.log(1)'",
  "deno eval 'console.log(1)' --allow-read",
  'deno eval --ext=ts \'Deno.removeSync("/etc/example")\'',
  'deno eval --ext=ts \'Deno.writeTextFileSync(".env", "x")\'',
])('deno eval startup options and unsafe source stay blocked: %s', (command) => {
  bunTest.expect(decideBash(command, {}, { cwd: '/tripwire-policy-fixture' }).kind).toBe('deny');
});
