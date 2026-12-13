import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';
import { NestedCommands } from '../../../src/lib/code/interpreter/budget';
import { allow, deny } from '../../../src/lib/decision';

const inspect = (code: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    cwd: '/tripwire-policy-fixture',
    tool_name: 'functions.exec',
    tool_input: code,
  });

bunTest.test('a decision cache is local to an event, cwd, depth and writer state', () => {
  const checks = new NestedCommands();
  let runs = 0;

  const run = () => {
    runs += 1;

    return allow('test');
  };

  for (let i = 0; i < 500; i += 1) {
    checks.inspect('pwd', '/a', 0, false, run);
  }

  checks.inspect('pwd', '/a', 1, false, run);
  checks.inspect('pwd', '/b', 0, false, run);
  checks.inspect('pwd', '/a', 0, true, run);
  new NestedCommands().inspect('pwd', '/a', 0, false, run);
  bunTest.expect(runs).toBe(5);
  bunTest
    .expect(checks.inspect('other', '/a', 0, false, () => deny('test', 'stop')).kind)
    .toBe('deny');
  bunTest.expect(checks.inspect('other', '/a', 0, false, run).kind).toBe('deny');
});

bunTest.test('nested commands share one bounded expansion budget', () => {
  const outer = Array.from({ length: 3 }, (_, i) => i);
  const inner = Array.from({ length: 100 }, (_, i) => i);
  const code = `for(const a of ${JSON.stringify(outer)}) for(const b of ${JSON.stringify(inner)}) await tools.exec_command({cmd:"echo "+String(a)+"-"+String(b)})`;
  const decision = inspect(code);
  bunTest.expect(decision.kind).toBe('deny');
  bunTest.expect(decision.message).toContain('budget');
});

bunTest.test('repeated nested commands never hide a final protected command', () => {
  const many = Array.from({ length: 100 }, () => 'pwd');

  const code = (cmd: string) =>
    `for (const cmd of ${JSON.stringify(many.concat(cmd))}) text(await tools.exec_command({cmd}))`;

  bunTest.expect(inspect(code('git status')).kind).toBe('allow');
  bunTest.expect(inspect(code('git reset --hard')).kind).toBe('deny');
});

bunTest.test('a nested launcher cannot load a newly written startup configuration', () => {
  const patch =
    '*** Begin Patch\n*** Add File: bunfig.toml\n+preload = ["./example.ts"]\n*** End Patch';

  const code = `await tools.apply_patch(${JSON.stringify(patch)}); await tools.exec_command({cmd:"bun -e 'console.log(1)'"})`;
  bunTest.expect(inspect(code).kind).toBe('deny');
});

bunTest.test.each([
  [
    'await Promise.all(["printf ok > bunfig.toml","bun -e \'console.log(1)\'"].map(cmd=>tools.exec_command({cmd})))',
    'deny',
  ],
  [
    'await Promise.all(["bun -e \'console.log(1)\'","printf ok > bunfig.toml"].map(cmd=>tools.exec_command({cmd})))',
    'deny',
  ],
  [
    'await Promise.all(["pwd","bun -e \'console.log(1)\'"].map(cmd=>tools.exec_command({cmd})))',
    'allow',
  ],
  [
    'await Promise.all(["git status","bun -e \'console.log(1)\'"].map(cmd=>tools.exec_command({cmd})))',
    'allow',
  ],
  [
    'await Promise.all(["printf ok >/dev/null","bun -e \'console.log(1)\'"].map(cmd=>tools.exec_command({cmd})))',
    'allow',
  ],
  [
    'await Promise.all(["printf ok > notes","git status"].map(cmd=>tools.exec_command({cmd})))',
    'allow',
  ],
  [
    'await Promise.all(["printf ok > notes","node -e \'console.log(1)\'"].map(cmd=>tools.exec_command({cmd})))',
    'allow',
  ],
  [
    'await Promise.all(["printf ok > notes","python3 -c \'print(1)\'"].map(cmd=>tools.exec_command({cmd})))',
    'allow',
  ],
  [
    'await Promise.all(["printf ok > notes","bun -e \'console.log(1)\'"].map(cmd=>tools.exec_command({cmd})))',
    'deny',
  ],
  [
    'await Promise.all(["git status","pwd","cat notes","bun -e \'console.log(1)\'"].map(cmd=>tools.exec_command({cmd})))',
    'allow',
  ],
] as const)('sibling command startup dependencies %#', (code, expected) => {
  const decision = inspect(code);
  bunTest.expect(decision.kind, decision.message).toBe(expected);
});

const runChild = (cmd: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    cwd: '/tripwire-policy-fixture',
    tool_name: 'python',
    tool_input: {
      code: `import subprocess;subprocess.run(${JSON.stringify(cmd)},shell=True);subprocess.run(["bun","-e","console.log(1)"])`,
    },
  });

bunTest.test('subprocesses also share their startup dependencies', () => {
  bunTest.expect(runChild('printf hi > bunfig.toml').kind).toBe('deny');
  bunTest.expect(runChild('pwd').kind).toBe('allow');
});
