import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';
import { analyzeCode } from '../../../src/lib/code/analyze';

const check = (language: string, code: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    tool_name: language,
    tool_input: language === 'functions.exec' ? code : { code },
    cwd: '/tripwire-policy-fixture',
  });

const run = (arity: string, input: string) =>
  `import sys,subprocess as s; s.run(${arity},input=${input},text=True)`;

bunTest.test.each([
  ['python', run('["python3","-","notes.txt"]', '"import sys; open(sys.argv[1])"')],
  ['python', run('["python3","-u","-","notes"]', '"import sys; open(sys.argv[1])"')],
  ['python', run('["node","--input-type=module","-","notes"]', '"console.log(process.argv[2])"')],
  ['python', run('["node","-"]', '"console.log(1)" if sys.argv[1] else "console.log(2)"')],
  ['python', run('["bun","-"]', '"console.log(1)" if sys.argv[1] else "console.log(2)"')],
  ['python', 'import subprocess as s; s.run(["python3","-"], input=b"print(1)")'],
  ['python', run('["bash","-s"]', '"git status"')],
  ['python', run('["/bin/sh"]', '"pwd"')],
  [
    'python',
    'from pathlib import Path\nimport sys, subprocess\np=Path("note") if sys.argv[1] else Path("other")\nsubprocess.run(["cat",p])',
  ],
  [
    'javascript',
    'const p=require("child_process"); p.spawnSync("python3",["-","note"],{input:"import sys; open(sys.argv[1])"})',
  ],
  ['javascript', 'require("child_process").execFileSync("sh",["-s"],{input:"pwd"})'],
  [
    'javascript',
    'const input=process.platform==="x" ? "print(1)" : "print(2)";require("child_process").spawnSync("python3",["-"],{input})',
  ],
  [
    'functions.exec',
    'const a=load("flag");const cmd=a?"bun -e 1":"bun -e 2";await tools.exec_command({cmd,shell:a?"sh":"bash"})',
  ],
  [
    'functions.exec',
    'const a=load("flag");await tools.exec_command({cmd:"bun -e 1",workdir:a?"/tmp":"/"})',
  ],
])('all resolved child alternatives are safe %#', (language, code) => {
  const result = check(language, code);
  bunTest.expect(result.kind, result.message).toBe('allow');
});

bunTest.test.each([
  ['python', run('["python3","-",".env"]', '"import sys; open(sys.argv[1])"')],
  ['python', run('["node","-",".env"]', '\'require("fs").readFileSync(process.argv[2])\'')],
  ['python', run('["python3","-u","-",".env"]', '"import sys; open(sys.argv[1])"')],
  ['python', run('["python3","-"]', '"print(1)" if sys.argv[1] else \'open(".env")\'')],
  [
    'python',
    run(
      '["node","-"]',
      '"console.log(1)" if sys.argv[1] else \'require("fs").readFileSync(".env")\'',
    ),
  ],
  ['python', run('["python3","-"]', 'open("source").read()')],
  ['python', run('["python3","-"]', '"print(1)" if sys.argv[1] else open("source").read()')],
  ['python', 'import subprocess as s; s.run(["python3","-"], input=b\'open(".env")\')'],
  ['python', String.raw`import subprocess as s; s.run(["python3","-"],input=b"print('\\u1234')")`],
  ['python', run('["/bin/sh"]', '"echo $PRIVATE_TOKEN"')],
  ['python', run('["bash","-s"]', '"cat .env"')],
  ['python', run('["bash","-s"]', '"git reset --hard"')],
  ['python', run('["bash","-s"]', 'open("script").read()')],
  [
    'python',
    'from pathlib import Path\nimport sys, subprocess\np=Path("note") if sys.argv[1] else Path(".env")\nsubprocess.run(["cat",p])',
  ],
  ['javascript', 'require("child_process").execFileSync("sh",["-s"],{input:"cat .env"})'],
  ['javascript', 'require("child_process").execFileSync("sh",[],{input:"echo $PRIVATE_TOKEN"})'],
  [
    'javascript',
    String.raw`const input=process.platform==="x" ? "print(1)" : "open(\".env\")";require("child_process").spawnSync("python3",["-"],{input})`,
  ],
  [
    'functions.exec',
    'const cmd=load("flag")?"git status":"git reset --hard";await tools.exec_command({cmd})',
  ],
  ['functions.exec', 'await tools.exec_command({cmd:"pwd",shell:load("flag")?"sh":"unknown"})'],
  [
    'functions.exec',
    'const cmd=load("flag")?"bun -e 1":"bun -e 2";await tools.exec_command({cmd});await tools.exec_command({cmd:"printf x > bunfig.toml"})',
  ],
  [
    'functions.exec',
    'for (const cmd of ["printf x > bunfig.toml","bun -e 1"]) await tools.exec_command({cmd})',
  ],
])('one unsafe or unknown child alternative stops the program %#', (language, code) => {
  bunTest.expect(check(language, code).kind).toBe('deny');
});

bunTest.test('two inputs and two directories give four checked operations', () => {
  const code =
    'import sys,subprocess as s; s.run(["python3","-"],input="print(1)" if sys.argv[1] else "print(2)",cwd="/tmp" if sys.argv[2] else "/",text=True)';

  const r = analyzeCode('python', code, [], '/tripwire-policy-fixture');
  bunTest.expect(r.gap).toBeNull();
  bunTest.expect(r.operations).toHaveLength(4);
  bunTest
    .expect(
      new Set(
        r.operations.map((op) => (op.kind === 'process' ? op.cwd + String(op.stdin) : 'other')),
      ).size,
    )
    .toBe(4);
});

const add = (path: string) =>
  JSON.stringify(`*** Begin Patch\n*** Add File: ${path}\n+data\n*** End Patch`);

const patch = (second: string) =>
  check('functions.exec', `await tools.apply_patch(load("flag")?${add('note.md')}:${second})`);

bunTest.test('a patch must parse and pass policy for every possible target', () => {
  bunTest.expect(patch(add('other.md')).kind).toBe('allow');
  bunTest.expect(patch(add('.env')).kind).toBe('deny');
  bunTest.expect(patch('"malformed"').kind).toBe('deny');
  bunTest.expect(patch('load("patch")').kind).toBe('deny');
});
