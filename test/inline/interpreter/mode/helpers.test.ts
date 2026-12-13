import * as bunTest from 'bun:test';

import { decide } from '../../../../src/dispatch';

const inspect = (code: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    tool_name: 'functions.exec',
    tool_input: { code },
    cwd: '/tripwire-policy-fixture',
  });

bunTest.test.each([
  'store("run",\'async(cmd)=>text((await tools.exec_command({cmd})).output)\');await eval(load("run"))("git status")',
  'store("run",\'async(cmd,opts={})=>{const r=await tools.exec_command({cmd,...opts});if(r.session_id)text(r);else text(r.output)}\');await eval(load("run"))("git status", {max_output_tokens:3000})',
  'const run=eval("async (cmd) => text(await tools.exec_command({cmd}))");await run("pwd");await run("git status")',
  'store("r","(cmd=>tools.exec_command({cmd}))");await Promise.all(["git status","pwd"].map(eval(load("r"))))',
  'store("cmd","git status");const status=load("cmd");text(await tools.exec_command({cmd:status}))',
  `const f="ok.py";const cmd=\`python3 - <<'PY'\\nprint("\${f}")\\nPY\`; text(await tools.exec_command({cmd}))`,
  `const p="notes.txt";const cmd=String.raw\`cat "\${p}"\`;text(await tools.exec_command({cmd}))`,
  `const p="notes.txt";text(await tools.exec_command({cmd:\`node -e 'console.log(require("fs").readFileSync("\${p}"))'\`}))`,
  'store("r", "cmd => tools.exec_command({cmd})");const a=eval(load("r"));const b=eval(load("r"));text(await a("pwd")); text(await b("git status"))',
  'const base="/tmp";const cmd="pwd";await eval(\'async (cmd) => text(await tools.exec_command({cmd,workdir:base}))\')(cmd)',
  'const run = (cmd) => tools.exec_command({cmd}); text(await run(`printf \'%s\\\\n\' "one two"`))',
  'const cmd = `printf "\\\\n"\\ngit status`;text(await tools.exec_command({cmd}))',
  `let x="abc"; const r=await tools.exec_command({cmd:\`printf "%s" '\\\`\${x}\\\`'\`}); text(r.output)`,
  'text(ALL_TOOLS.filter(t=>t.name.includes("work")).map(t=>t.name)); text(await tools.exec_command({cmd:"pwd"}))',
])('checks complete Code Mode source and exact templates %#', (code) => {
  const decision = inspect(code);
  bunTest.expect(decision.kind, decision.message).toBe('allow');
});

bunTest.test.each([
  'store("run",\'async(cmd)=>text((await tools.exec_command({cmd})).output)\');await eval(load("run"))("git reset --hard")',
  'store("run",\'async(cmd,opts={})=>{const r=await tools.exec_command({cmd,...opts}); text(r.output)}\');await eval(load("run"))("git status",{cmd:"git reset --hard"})',
  'const run=eval("async (cmd) => text(await tools.exec_command({cmd}))");await run("git reset --hard")',
  'store("r","(cmd=>tools.exec_command({cmd}))");await Promise.all(["pwd","git reset --hard"].map(eval(load("r"))))',
  'store("cmd","git reset --hard");const status=load("cmd");text(await tools.exec_command({cmd:status}))',
  'await eval(load("run"))("git status")',
  'store("run","x=>tools.exec_command({cmd:x})"); store("run","other"); await eval(load("run"))("git status")',
  'if(load("condition")) store("cmd","pwd");text(await tools.exec_command({cmd:load("cmd")}))',
  'const run=eval("cmd=>tools.exec_command({cmd});other()");await run("git status")',
  'eval("console.log(1)")',
  'store("run",\'async(cmd)=>tools.exec_command({cmd})\');const e=eval;await e(load("run"))("git status")',
  'store("cmd","pwd");await tools.exec_command({cmd:load("cmd")});store("cmd","value")',
  `const p="env";text(await tools.exec_command({cmd:\`node -e 'console.log(require("fs").readFileSync("\\u002e\${p}"))'\`}))`,
  'await tools.exec_command({cmd:`printf ok\\ngit reset --hard`})',
  'await tools.exec_command({cmd:`git reset \\u{2d}\\x2dhard`})',
  `await tools.exec_command({cmd:\`git reset \${load("arg")}\`})`,
  'store("cmd","pwd");store(load("key"),"git reset --hard");await tools.exec_command({cmd:load("cmd")})',
  'store("x","() => 1");eval(load("x"))("pwd");eval(load("missing"))',
  'store("cmd","pwd");let p="notes.txt";const run=eval(\'x=>{p=".env";return tools.exec_command({cmd:x})}\');run("pwd")',
  'await tools.exec_command({cmd:load("missing")})',
  'const tag=load("tag");text(tag`whatever`)',
  'const String={raw:x=>load("other")};text(String.raw`pwd`)',
])('blocks incomplete and unsafe helpers or templates %#', (code) => {
  const decision = inspect(code);
  bunTest.expect(decision.kind, decision.message).toBe('deny');
});

const patch = (body: string) =>
  inspect(
    `text(await tools.apply_patch(${JSON.stringify(`*** Begin Patch\n${body}\n*** End Patch`)}))`,
  );

bunTest.test.each([
  ['*** Add File: notes.txt\n+ok', 'allow'],
  ['*** Update File: src/index.ts\n@@\n-abc\n+def', 'allow'],
  ['*** Add File: .env\n+not-a-secret', 'deny'],
  ['*** Add File: ok.txt\n+ok\n*** Update File: .env\n@@\n-abc\n+def', 'deny'],
  ['*** Update File: notes.txt\n*** Move to: .env\n@@\n-a\n+b', 'deny'],
  ['*** Delete File: src/index.ts', 'deny'],
  ['*** Delete File: /tmp/fixture-output.txt', 'allow'],
  ['*** Unknown header: notes.txt', 'deny'],
  ['*** Add File: notes.txt\n+ok\n*** Unknown header: .env', 'deny'],
  ['*** Update File: notes.txt\n*** Move to: /work/a\n*** Move to: /work/b', 'deny'],
  ['*** Add File: src/widget.ts\n+// TODO: finish the renderer', 'warn'],
] satisfies [string, 'allow' | 'warn' | 'deny'][])(
  'inspects every patch target and its added content %#',
  (body, kind) => {
    const decision = patch(body);
    bunTest.expect(decision.kind, decision.message).toBe(kind);
  },
);
