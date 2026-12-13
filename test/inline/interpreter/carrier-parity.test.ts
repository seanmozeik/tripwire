import * as bunTest from 'bun:test';

import { decide, decideBash } from '../../../src/dispatch';

const cwd = '/tripwire-policy-fixture';

const codeMode = (cmd: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    cwd,
    tool_name: 'functions.exec',
    tool_input: `const cmd=${JSON.stringify(cmd)};text(await tools.exec_command({cmd}))`,
  });

const shell = (command: string) => decideBash(command, {}, { cwd });

bunTest.test.each([
  'if test -d foo; then p=one; else p=two; fi; python3 -c \'import sys; print(open(sys.argv[1]).read())\' "$p"',
  'if test -d foo; then p=one; else p=two; fi; node -e \'require("fs").readFileSync(process.argv[1])\' "$p"',
  'if test -d foo; then p=one; else p=two; fi; python3 -c "print(open(\'$p\').read())"',
  'if test -d foo; then p=one; else p=two; fi; python3 - "$p" <<\'PY\'\nimport sys\nprint(open(sys.argv[1]).read())\nPY',
  'if test -d foo; then p=one; else p=two; fi; node - "$p" <<\'JS\'\nrequire("fs").readFileSync(process.argv[2])\nJS',
  "if test -d foo; then p=one; else p=two; fi; node -e \"require('fs').readFileSync('$p')\"",
  'if test -d foo; then p=one; else p=two; fi; bun -e "console.log(await Bun.file(\'$p\').text())"',
  'if test -d foo; then p=one; else p=two; fi; python3 -c \'import sys; print(open(sys.argv[1]).read())\' "$p.txt"',
  'if test -d foo; then p=one; else p=two; fi; node -e \'require("fs").readFileSync(process.argv[1])\' "$p.txt"',
])('keeps every shell branch through an interpreter argument %#', (command) => {
  bunTest.expect(shell(command).kind).toBe('allow');

  for (const name of ['one', 'two']) {
    const verdict = shell(command.replace(`=${name}`, '=.env'));

    bunTest.expect(verdict.kind).toBe('deny');
    bunTest.expect(verdict.rule).toBe('read-env');
  }
});

type Child = readonly [string, string, string];

const quote = (word: string) => `'${word.replaceAll("'", String.raw`'\''`)}'`;

const python = (leaf: Child) => `import subprocess;subprocess.run(${JSON.stringify(leaf)})`;

const node = (leaf: Child) =>
  `require("node:child_process").execFileSync(${JSON.stringify(leaf[0])},${JSON.stringify(leaf.slice(1))})`;

const carriers = (leaf: Child) => [
  leaf.map((word) => quote(word)).join(' '),
  `python3 - <<'PY'\n${python(leaf)}\nPY`,
  `node - <<'JS'\n${node(leaf)}\nJS`,
  `python3 -c ${quote(python(['node', '-e', node(leaf)]))}`,
  `node -e ${quote(node(['python3', '-c', python(leaf)]))}`,
];

const leaves: Child[] = [
  [
    'python3',
    '-c',
    'import json;files=["first.txt","middle.txt","last.txt"];print([json.loads(open(files[i]).read()) for i in range(len(files))])',
  ],
  [
    'node',
    '-e',
    'const fs=require("fs"),files=["first.txt","middle.txt","last.txt"];for(let i=0;i<files.length;i++){console.log(JSON.parse(fs.readFileSync(files[i],"utf8")))}',
  ],
];

for (const [exe, flag, source] of leaves) {
  for (const entry of [shell, codeMode]) {
    bunTest.test(`checks every nested ${exe} read through ${entry.name}`, () => {
      for (const command of carriers([exe, flag, source])) {
        const decision = entry(command);
        bunTest.expect(decision.kind, decision.message).toBe('allow');
      }

      for (const position of ['first.txt', 'middle.txt', 'last.txt']) {
        const changed = source.replace(position, '.env');

        for (const command of carriers([exe, flag, changed])) {
          const decision = entry(command);
          bunTest.expect(decision.kind, decision.message).toBe('deny');
          bunTest.expect(decision.rule, decision.message).toBe('read-env');
        }
      }
    });
  }
}
