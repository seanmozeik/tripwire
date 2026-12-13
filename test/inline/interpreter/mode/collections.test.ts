import * as bunTest from 'bun:test';

import { decide } from '../../../../src/dispatch';

const inspect = (code: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    cwd: '/tripwire-policy-fixture',
    tool_name: 'functions.exec',
    tool_input: { code },
  });

bunTest.test.each([
  [
    'store("targets",["pwd","git status"]);for(const cmd of load("targets"))text(await tools.exec_command({cmd}))',
    'allow',
  ],
  [
    'store("opts",{cmd:"pwd",max_output_tokens:120});text(await tools.exec_command(load("opts")))',
    'allow',
  ],
  [
    'store("opts",{cmd:"git status",workdir:"/tmp"});text(await tools.exec_command({...load("opts"),yield_time_ms:100}))',
    'allow',
  ],
  [
    'store("pairs",[{cmd:"pwd"},{cmd:"git status"}]);text(await Promise.all(load("pairs").map(({cmd})=>tools.exec_command({cmd}))))',
    'allow',
  ],
  [
    'store("runs",{first:"pwd",second:"git status"});for(const [k,cmd] of Object.entries(load("runs")))text([k,await tools.exec_command({cmd})])',
    'allow',
  ],
  [
    'const cmds=["pwd","git status"];store("cmds",cmds);await Promise.all(load("cmds").map(cmd=>tools.exec_command({cmd})))',
    'allow',
  ],
  [
    'store("cmd","git status"); store("run",\'async cmd=>text(await tools.exec_command({cmd,...(cmd.startsWith("git")||cmd.startsWith("ls")?{max_output_tokens:5000}:{})}))\'); await eval(load("run"))(load("cmd"))',
    'allow',
  ],
  [
    'for(const i of Array.from({length:4},(_,i)=>i+1))text(await tools.exec_command({cmd:"cat files/"+i}))',
    'allow',
  ],
  [
    'const p="ok"; const cmd="echo "+p; const meta=cmd.startsWith("git")||cmd.startsWith("echo"); text(await tools.exec_command({cmd,...(meta?{max_output_tokens:100}:{})}))',
    'allow',
  ],
  [
    'const tasks={a:()=>"pwd",b:()=>"git status"};for(const key of Object.keys(tasks))text(key)',
    'allow',
  ],
  [
    'const tasks={a:()=>"pwd",b:()=>"git status"};for(const [k,f] of Object.entries(tasks))text(await tools.exec_command({cmd:f()}))',
    'allow',
  ],
  [
    'store("targets",["pwd","git reset --hard"]);for(const cmd of load("targets"))text(await tools.exec_command({cmd}))',
    'deny',
  ],
  [
    'store("opts",{cmd:"git reset --hard",max_output_tokens:120});text(await tools.exec_command(load("opts")))',
    'deny',
  ],
  [
    'store("opts",{cmd:"git status",workdir:"/tmp"});text(await tools.exec_command({...load("opts"),cmd:"git reset --hard"}))',
    'deny',
  ],
  [
    'store("pairs",[{cmd:"pwd"},{cmd:"git reset --hard"}]);text(await Promise.all(load("pairs").map(({cmd})=>tools.exec_command({cmd}))))',
    'deny',
  ],
  [
    'store("runs",{first:"pwd",second:"git reset --hard"});for(const [k,cmd] of Object.entries(load("runs")))text([k,await tools.exec_command({cmd})])',
    'deny',
  ],
  [
    'const cmds=["pwd"];store("cmds",cmds);cmds[0]="git reset --hard";await tools.exec_command({cmd:load("cmds")[0]})',
    'deny',
  ],
  [
    'const cmds=["pwd"];store("cmds",cmds);const alias=load("cmds");alias[0]="git reset --hard";await tools.exec_command({cmd:load("cmds")[0]})',
    'deny',
  ],
  [
    'const cmd=load("prior");store("cs",[cmd]);text(await tools.exec_command({cmd:load("cs")[0]}))',
    'deny',
  ],
  [
    'const tasks={a:()=>"pwd",b:()=>"git reset --hard"};for(const [k,f] of Object.entries(tasks))text(await tools.exec_command({cmd:f()}))',
    'deny',
  ],
  [
    'const tasks={a:()=>"pwd",b:()=>tools.exec_command({cmd:"git reset --hard"})};for(const f of Object.values(tasks))text(await f())',
    'deny',
  ],
  [
    'const tasks={a:()=>"pwd",b:()=>tools.exec_command({cmd:"git reset --hard"})};text(Object.entries(tasks))',
    'deny',
  ],
  [
    'store("tasks",{run:()=>"pwd"});text(await tools.exec_command({cmd:load("tasks").run()}))',
    'deny',
  ],
] satisfies [string, 'allow' | 'deny'][])(
  'Code Mode collection and iteration %#',
  (code, expected) => {
    const result = inspect(code);

    bunTest.expect(result.kind, result.message).toBe(expected);
  },
);
