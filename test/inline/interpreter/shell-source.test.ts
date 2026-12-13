import * as bunTest from 'bun:test';

import { decideBash } from '../../../src/dispatch';
import { analyzeBash } from '../../../src/lib/bash';
import { interpreterInput } from '../../../src/lib/code/carriers';

const cwd = '/tripwire-policy-fixture';
const check = (command: string) => decideBash(command, {}, { cwd });

const source = (command: string) => {
  const invocation = analyzeBash(command, { cwd }).invocations.at(-1);
  const input = invocation === undefined ? null : interpreterInput(invocation);

  return input?.kind === 'source' ? input.source : null;
};

bunTest.test.each([
  'S=/tmp/logs; python3 - <<PY\nprint(open("$S/report.txt").read())\nPY',
  `D="src logs"; F=report.txt; python3 - <<PY\nprint(open("\${D}/$F").read())\nPY`,
  'S=/tmp/logs && python3 - <<PY\nimport json\nprint(json.loads(open("$S/report.txt").read()))\nPY',
  'S=/tmp/logs; node - <<JS\nrequire("node:fs").readFileSync("$S/report.txt","utf8")\nJS',
  'F=report.txt; bun - <<JS\nconsole.log(await Bun.file("$F").text())\nJS',
  'S=/tmp/logs; python3 - <<-PY\n\tprint(open("$S/report.txt").read())\n\tPY',
])('resolves the submitted heredoc before applying path rules %s', (command) => {
  bunTest.expect(check(command).kind).toBe('allow');
  bunTest.expect(check(command.replace('report.txt', '.env')).rule).toBe('read-env');
});

bunTest.test('the shell decodes only its own heredoc escapes once', () => {
  bunTest
    .expect(source('python3 - <<PY\nprint("\\n\\\\n\\$S\\`")\nPY'))
    .toBe('print("\\n\\n$S`")\n');
  bunTest.expect(source("python3 - <<'PY'\nprint('\\\\n$S')\nPY")).toBe("print('\\\\n$S')\n");
  bunTest
    .expect(source('node - <<JS\nconsole.log(/end$/.test("end"))\nJS'))
    .toBe('console.log(/end$/.test("end"))\n');
  bunTest.expect(source("python3 - <<-'PY'\n\tprint('$S')\n\tPY")).toBe("print('$S')\n");
});

bunTest.test.each([
  'python3 - <<PY\nprint("$UNKNOWN")\nPY',
  'S=notes python3 - <<PY\nprint("$S")\nPY',
  'S=notes; S=other python3 - <<PY\nprint("$S")\nPY',
  `S=notes; python3 - <<PY\nprint("\${S:-other}")\nPY`,
  'S=notes; python3 - <<PY\nprint("$S[2]")\nPY',
  'true && S=notes; python3 - <<PY\nprint("$S")\nPY',
  'S=notes; python3 - <<PY\nprint("$S\\\nname")\nPY',
  'S=notes; python3 - <<PY\nprint("$(printf abc)")\nPY',
  'S=notes; python3 - <<PY\nprint("`printf abc`")\nPY',
  'RANDOM=1; python3 - <<PY\nprint("$RANDOM")\nPY',
  'S=notes; python3 - <<PY\nprint("$((1+2))")\nPY',
  'S=notes; python3 - <<PY\nprint("$1")\nPY',
])('keeps unknown or executable expansions closed %s', (command) => {
  bunTest.expect(check(command).kind).toBe('deny');
});

bunTest.test.each([
  'base=/tmp/sample; folder=$base/logs',
  `base="/tmp/with spaces"; folder="\${base}/logs"`,
  'folder=~/reports',
  'if test -f marker; then folder=/tmp/one; else folder=/tmp/two; fi',
  'if test -f marker; then folder=logs; else folder=notes; fi',
])('known scalar sources retain their exact path bytes %#', (prefix) => {
  const cmd = `${prefix};python3 - <<PY\nprint(open("$folder/report.txt").read())\nPY`;
  const result = check(cmd);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(check(cmd.replace('report.txt', '.env')).rule).toBe('read-env');
});

bunTest.test.each([
  'if test -f marker; then F=one; else F=.env; fi',
  'if test -f marker; then F=.env; else F=two; fi',
  'if test -f marker; then F=one; else F=$UNKNOWN; fi',
  'if test -f marker; then F=one; fi',
  'if test -f marker; then F=$(cat file); else F=two; fi',
  'F=report.txt; read F',
  'A=notes; F=$A; A=other',
  `F=\${D:-other}`,
  'F=$RANDOM',
])('a partially known or stale scalar cannot hide a read %#', (prefix) => {
  bunTest.expect(check(`${prefix};python3 - <<PY\nprint(open("$F").read())\nPY`).kind).toBe('deny');
});

bunTest.test('a conditional source variable is bound once for all its uses', () => {
  const prefix = 'if test -f marker; then F=notes; else F=report; fi';
  const copies = Array.from({ length: 8 }, () => '"$F"').join(',');
  const command = `${prefix};node - <<JS\nconsole.log([${copies}])\nJS`;
  bunTest.expect(check(command).kind).toBe('allow');

  const reads = command.replace(
    'console.log',
    () => 'require("fs").readFileSync("$F");console.log',
  );

  bunTest.expect(check(reads.replace('F=report', 'F=.env')).rule).toBe('read-env');
});
