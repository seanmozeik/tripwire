import * as bunTest from 'bun:test';

import { decide, decideBash } from '../../../src/dispatch';
import { analyzeCode } from '../../../src/lib/code/analyze';

const cwd = '/tripwire-policy-fixture';

const cell = (code: string) =>
  decide({ hook_event_name: 'PreToolUse', tool_name: 'functions.exec', tool_input: code, cwd });

const check = (runtime: string, source: string) =>
  decideBash(`${runtime} - <<'SOURCE'\n${source}\nSOURCE`, {}, { cwd });

bunTest.test.each([
  [
    'python3',
    'import subprocess as s,sys;s.run(["git","status"] if sys.stdin.isatty() else ["pwd"])',
    '["pwd"]',
    '["git","reset","--hard"]',
  ],
  [
    'python3',
    'import subprocess as s;s.run(args=(["git","diff"] if input() else ["pwd"]))',
    '["pwd"]',
    '["cat",".env"]',
  ],
  [
    'node',
    'const cp=require("node:child_process");cp.execFileSync("git",process.argv[9]?["status"]:["diff","--stat"])',
    '["diff","--stat"]',
    '["reset","--hard"]',
  ],
  [
    'bun',
    'Bun.spawnSync(Bun.argv[9]?["git","status"]:["pwd"])',
    '["pwd"]',
    '["git","reset","--hard"]',
  ],
  [
    'node',
    'const cp=require("child_process");cp.execSync("rm example.txt",process.argv[9]?{cwd:"/tmp"}:{cwd:"/tmp",timeout:200})',
    '"/tmp",timeout',
    '"/",timeout',
  ],
])('inspects complete alternative argv and option records %#', (runner, source, safe, unsafe) => {
  const result = check(runner, source);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(check(runner, source.replace(safe, unsafe)).kind).toBe('deny');
});

bunTest.test.each([
  'await tools.exec_command(load("flag")?{cmd:"rm example.txt",workdir:"/tmp"}:{cmd:"pwd",workdir:"/"})',
  'await tools.exec_command({cmd:"git status",...(load("flag")?{max_output_tokens:800}:{})})',
  'const cmd="git status";await tools.exec_command({cmd,...(/git/.test(cmd)?{sandbox_permissions:"require_escalated",justification:"read"}:{}),yield_time_ms:5})',
  'await tools.exec_command({cmd:"cat .env",...(load("flag")?{cmd:"git diff"}:{}),cmd:"pwd"})',
  'await tools.exec_command({...{cmd:"pwd"},...(load("flag")?{cmd:"git diff"}:{}),...(load("other")?{workdir:"/tmp"}:{})})',
])(
  'preserves the association between commands, working directories and optional flags %#',
  (code) => {
    const result = cell(code);
    bunTest.expect(result.kind, result.message).toBe('allow');
  },
);

bunTest.test.each([
  'await tools.exec_command({cmd:"pwd",...(load("flag")?{cmd:"cat .env"}:{})})',
  'await tools.exec_command({cmd:"git reset --hard",...(load("flag")?{cmd:"git diff"}:{})})',
  'await tools.exec_command(load("flag")?{cmd:"pwd"}:{cmd:"rm example.txt",workdir:"/"})',
  'await tools.exec_command({cmd:"pwd",...(load("flag")?{shell:"unknown"}:{})})',
  'await tools.exec_command({cmd:"pwd",...(load("flag")?load("opts"):{})})',
  'await tools.exec_command({cmd:"pwd",...(load("flag")?{[load("key")]:"unsafe"}:{})})',
  'await tools.exec_command({cmd:"pwd",...(load("flag")?{max_output_tokens:tools.exec_command({cmd:"cat .env"})}:{})})',
  'await tools.exec_command({cmd:"pwd",...(load("flag")?{get cmd(){return "cat .env"}}:{})})',
])('a later override, missing branch, unknown input or evaluated argument can deny %#', (code) => {
  bunTest.expect(cell(code).kind).toBe('deny');
});

bunTest.test('all alternatives from one launch share their group, later calls do not', () => {
  const code =
    'await tools.exec_command({cmd:"pwd",...(load("flag")?{cmd:"git status"}:{}),max_output_tokens:await tools.exec_command({cmd:"pwd"})});await tools.exec_command({cmd:"pwd"})';

  const r = analyzeCode('typescript', code, [], cwd, { codeMode: true });
  bunTest.expect(r.gap).toBeNull();
  bunTest
    .expect(r.operations.map((op) => (op.kind === 'shell' ? [op.group, op.command] : null)))
    .toEqual([
      [0, 'pwd'],
      [1, 'git status'],
      [1, 'pwd'],
      [3, 'pwd'],
    ]);
});

bunTest.test('the total number of option rows is bounded', () => {
  const spreads = '...(load("flag")?{max_output_tokens:10}:{}),'.repeat(5);
  bunTest.expect(cell(`await tools.exec_command({${spreads}cmd:"pwd"})`).kind).toBe('deny');
});

bunTest.test.each([
  'open(input("name"))',
  'import os;os.unlink(input())',
  'import subprocess as s; s.run([input()])',
  'eval(input())',
  'import sys;open(".env" if sys.stdout.isatty() else "file")',
])('interactive data may not supply effect targets %#', (code) => {
  bunTest.expect(check('python3', code).kind).toBe('deny');
});
