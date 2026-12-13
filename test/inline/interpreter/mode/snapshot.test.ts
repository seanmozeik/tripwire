import * as bunTest from 'bun:test';

import { decide } from '../../../../src/dispatch';
import { mergeWithDefaults } from '../../../../src/lib/config';

const event = (code: string) => ({
  hook_event_name: 'PreToolUse',
  tool_name: 'functions.exec',
  tool_input: { code },
  cwd: '/tripwire-policy-fixture',
});

const helper = 'async(cmd,options={})=>text(await tools.exec_command({cmd,...options}))';
const execute = 'await eval(load("runner"))(load("command"),{workdir:load("dir")})';

const inspect = (code: string, command: string, runner = helper, dir = '/tmp') =>
  decide(
    event(code),
    {},
    {
      codeModeStore: new Map([
        ['runner', runner],
        ['command', command],
        ['dir', dir],
      ]),
    },
  );

bunTest.test.each([
  ['git status', 'allow'],
  ["python3 -c 'print(2+2)'", 'allow'],
  ['node -e \'require("fs").readFileSync(".env")\'', 'deny'],
  ['git reset --hard', 'deny'],
  ['cat .env', 'deny'],
] satisfies [string, 'allow' | 'deny'][])(
  'checks host-supplied helper contents and all loaded arguments for %s',
  (command, kind) => {
    const result = inspect(execute, command);
    bunTest.expect(result.kind, result.message).toBe(kind);
  },
);

bunTest.test('rechecks the helper and its workdir for every decision', () => {
  bunTest.expect(inspect(execute, 'rm example.txt').kind).toBe('allow');
  bunTest.expect(inspect(execute, 'rm example.txt', helper, '/').kind).toBe('deny');
  bunTest
    .expect(inspect(execute, 'pwd', '()=>tools.exec_command({cmd:"git reset --hard"})').kind)
    .toBe('deny');
  bunTest.expect(inspect(execute, 'pwd', '()=>eval(load("unknown"))()').kind).toBe('deny');
  bunTest.expect(inspect(execute, 'pwd', '() => 1; unexpected()').kind).toBe('deny');
  bunTest.expect(inspect(execute, 'pwd', 'x'.repeat(65_537)).kind).toBe('deny');
  bunTest.expect(decide(event(execute)).kind).toBe('deny');
});

bunTest.test('untrusted event fields cannot opt in to host bindings', () => {
  const source = event(execute);
  const codeModeStore = { runner: helper, command: 'pwd', dir: '/tmp' };
  const spoofed = { ...source, codeModeStore, tool_input: { ...source.tool_input, codeModeStore } };
  bunTest.expect(decide(spoofed).kind).toBe('deny');
  bunTest.expect(Object.keys(mergeWithDefaults({}))).not.toContain('codeModeStore');
});

bunTest.test.each([
  'store("command","git reset --hard");',
  'if(load("flag"))store("command","git reset --hard");',
  'store(load("key"),"git reset --hard");',
  'store("runner","x=>tools.exec_command({cmd:x+\' ; git reset --hard\'})");',
  'Promise.resolve().then(()=>store("command","git reset --hard"));',
])('a store effect cannot reuse the original host value %#', (prefix) => {
  bunTest.expect(inspect(prefix + execute, 'pwd').kind).toBe('deny');
});

bunTest.test('unconditional replacement before the first read uses the final value', () => {
  const update = 'store("command","git reset --hard");store("command","git status");';
  bunTest.expect(inspect(update + execute, 'pwd').kind).toBe('allow');
  bunTest.expect(inspect(`${execute};store("command","pwd")`, 'pwd').kind).toBe('deny');
  bunTest
    .expect(inspect(`store("command","pwd");store("command","cat .env");${execute}`, 'pwd').kind)
    .toBe('deny');
});

bunTest.test('chains exact edits of the same stored string before submitting it', () => {
  const prepare =
    'store("command", load("command").trim().replace("OLD", "git").replaceAll("NEW", "status"));';

  const again = 'store("command", load("command").replace("status", "diff"));';
  bunTest.expect(inspect(prepare + again + execute, '  OLD NEW  ').kind).toBe('allow');
  bunTest.expect(inspect(prepare + again + execute, 'OLD reset --hard').kind).toBe('deny');
  const bad = 'store("command",load("command").replace("status", "reset --hard"));';
  bunTest.expect(inspect(bad + execute, 'git status').kind).toBe('deny');
  bunTest.expect(inspect(prepare + execute, '  cat .env  ').kind).toBe('deny');
});

bunTest.test('a changed helper is parsed from its new body', () => {
  const update = 'store("runner",load("runner").replace("COMMAND","pwd"));';
  const body = 'async()=>tools.exec_command({cmd:"COMMAND"})';
  bunTest.expect(inspect(update + execute, 'pwd', body).kind).toBe('allow');
  bunTest
    .expect(inspect(update.replace('pwd', 'cat .env') + execute, 'pwd', body).kind)
    .toBe('deny');
});

bunTest.test.each([
  'text(load("command"));store("command",load("command").trim());',
  'if(load("flag"))store("command",load("command").trim());',
  'store("command",load("command").replace("x",load("command")));',
  'Promise.resolve().then(()=>store("command",load("command").trim()));',
  'const edit=()=>store("command",load("command").trim());edit();',
])('edits involving other reads or deferred writes stay uncertain %#', (prefix) => {
  bunTest.expect(inspect(prefix + execute, 'pwd').kind).toBe('deny');
});
