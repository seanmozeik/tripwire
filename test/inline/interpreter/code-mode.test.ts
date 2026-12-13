import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';

const inspect = (tool_input: unknown, tool_name = 'functions.exec') =>
  decide({ hook_event_name: 'PreToolUse', tool_name, tool_input, cwd: '/tripwire-policy-fixture' });

bunTest.test.each([
  'text(await tools.exec_command({cmd:"git status --short"}))',
  'const run=async(cmd)=>text((await tools.exec_command({cmd})).output); await Promise.all(["git status","printf ok"].map(run))',
  'const run=async(cmd:string)=>text((await tools.exec_command({cmd})).output); await Promise.all(["git status","printf ok"].map(run))',
  'const opts={workdir:"/tmp", max_output_tokens:432}; const run=(cmd)=>tools.exec_command({...opts,cmd}); for(const x of ["git status","git status"])text(await run(x))',
  'const results = await Promise.all(["git status","pwd"].map(cmd=>tools.exec_command({cmd}))); for(const {output} of results)text(output)',
  'text(await tools.exec_command({cmd:`python3 -c \'print(open("README.md").read())\'`}))',
  'const {exec_command: run} = tools; text(await run({cmd:"git status"}))',
  'const run=async (cmd,opts={})=>{const r=await tools.exec_command({cmd, ...opts}); if(r.session_id)text(r);else text(r.output)}; await run("ls")',
  String.raw`const r=await tools.exec_command({cmd:"cat README.md"}); text(r.output.split("\n").slice(0,5).join("\n"))`,
  'const p = await tools.write_stdin({session_id:1,chars:""}); text(p.output)',
  'for(const cmd of ["git status","pwd"]){const r=await tools.exec_command({cmd}); text(r.output)}',
  'interface Run {cmd:string}; type Tasks = Run[]; const tasks:Tasks=[{cmd:"pwd"},{cmd:"git status"}]; for await(const {cmd} of tasks)text(await tools.exec_command({cmd}))',
  'const commands=["pwd","git status"] as const; for(const cmd of commands) text(await tools.exec_command({cmd} satisfies Record<string,string>))',
  'const list=[["pwd",1],["git status",2]]; for(const [cmd,...ids] of list){text({ids,...await tools.exec_command({cmd})})}',
  `const run = (p,cmd=\`cat \${p}\`) => tools.exec_command({cmd}); text(await run("README.md"))`,
  'const run = async({cmd}: {cmd:string}) => (await tools.exec_command({cmd})).output; text(await run({cmd:"pwd"}))',
  'const cmd="git status";const opts={login:true,tty:false,shell:"/bin/zsh",max_output_tokens:200};text(await tools.exec_command({cmd,...opts}))',
  'store("rows",[{cmd:"pwd"}]); text(load("rows")); await yield_control(); notify("ok")',
  `const out = await Promise.all(["a","b"].map(f=>tools.exec_command({cmd:\`cat \${f}.ts\`}))); text(out.map(x=>x.output))`,
  'const r=await tools.exec_command({cmd:"pwd"}); if (r.session_id) text(await tools.write_stdin({session_id:r.session_id,chars:""}))',
])('Code Mode inspects a stateless tool pipeline %#', (code) => {
  for (const result of [inspect(code), inspect({ code }, 'exec')]) {
    bunTest.expect(result.kind, result.message).toBe('allow');
  }
});

bunTest.test.each([
  'await tools.exec_command({cmd:load("foo")})',
  'const x={cmd:"pwd"};x.cmd="git reset --hard";await tools.exec_command(x)',
  'await tools.exec_command({cmd:"pwd",shell:load("shell")})',
  'await tools.exec_command({cmd:"pwd",env:{}})',
  'await tools.exec_command({cmd:"pwd",shell:"pwsh"})',
  'await tools.exec_command({cmd:"pwd",workdir:load("here")})',
  'await tools.exec_command({cmd:"pwd",...load("opts")})',
  String.raw`await tools.write_stdin({session_id:4,chars:"git status\n"})`,
  'await tools.write_stdin({session_id:4,chars:load("input")})',
  'await tools.unknown({cmd:"pwd"})',
  'const r=await tools.exec_command({cmd:"pwd"}); await tools.exec_command({cmd:r.output})',
  `const run = f=>tools.exec_command({cmd:\`cat \${f}\`}); await run(load("path"))`,
  'text(await tools.exec_command({cmd:"pwd",workdir:"somewhere"}))',
  'await tools.exec_command({cmd:""})',
  'tools.exec_command({get cmd(){return "pwd"}})',
  'text(await tools.exec_command({cmd:"pwd",env:load("session")}))',
  'text(await tools.exec_command({cmd:JSON.parse(load("args")).cmd}))',
])('Code Mode rejects unresolved tool effects %#', (code) => {
  bunTest.expect(inspect({ code }).kind).toBe('deny');
});

bunTest.test.each([
  [
    'const opts={workdir:"/tmp", max_output_tokens:432}; const run=(cmd)=>tools.exec_command({...opts,cmd}); for(const x of ["git status","git reset --hard"])text(await run(x))',
    'git-reset-hard',
  ],
  ['text(await tools.exec_command({cmd:`python3 -c \'print(open(".env").read())\'`}))', 'read-env'],
  [
    'const run=async(cmd:string)=>text((await tools.exec_command({cmd})).output); await Promise.all(["git status","git reset --hard"].map(run))',
    'git-reset-hard',
  ],
  [
    'const results = await Promise.all(["git status","git reset --hard"].map(cmd=>tools.exec_command({cmd}))); for(const {output} of results)text(output)',
    'git-reset-hard',
  ],
  [
    'let cmd="pwd";const run=(c=cmd)=>tools.exec_command({cmd:c});cmd="git reset --hard";await run()',
    'git-reset-hard',
  ],
  [
    'const jobs=[{args:["pwd"]},{args:["git reset --hard"]}];for(const {args:[cmd]} of jobs)text(await tools.exec_command({cmd}))',
    'git-reset-hard',
  ],
  [
    'const run = (cmd) => tools.exec_command({cmd}); await run(`node -e \'require("fs").readFileSync(".env")\'`)',
    'read-env',
  ],
] satisfies [string, string][])(
  'Code Mode checks the nested command with shell policy %#',
  (code, rule) => {
    const result = inspect({ code });
    bunTest.expect(result.kind, result.message).toBe('deny');
    bunTest.expect(result.rule, result.message).toBe(rule);
  },
);

bunTest.test('Code Mode globals are exclusive to the Code Mode input carrier', () => {
  for (const tool of ['javascript', 'typescript', 'Bash', 'js_repl']) {
    bunTest
      .expect(inspect({ code: 'text(await tools.exec_command({cmd:"pwd"}))' }, tool).kind)
      .toBe('deny');
  }

  bunTest.expect(inspect({ command: 'git status' }, 'exec').kind).toBe('allow');
  bunTest.expect(inspect({ command: 'git reset --hard' }, 'exec').rule).toBe('git-reset-hard');
  bunTest.expect(inspect({ command: 'pwd', code: 'irrelevant()' }).kind).toBe('deny');
});
