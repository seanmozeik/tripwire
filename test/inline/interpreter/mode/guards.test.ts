import * as bunTest from 'bun:test';

import { decide } from '../../../../src/dispatch';

const check = (code: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    tool_name: 'functions.exec',
    cwd: '/tripwire-policy-fixture',
    tool_input: code,
  });

bunTest.test.each([
  'if(load("cmd")==="pwd") await tools.exec_command({cmd:load("cmd")})',
  'if(load("dir")!=="/tmp") throw Error("dir");await tools.exec_command({cmd:"pwd",workdir:load("dir")})',
  'const cmd=load("cmd");if(["git status","pwd"].includes(cmd)) await tools.exec_command({cmd})',
  'if(!["pwd","git status"].includes(load("cmd"))) throw Error("unsafe"); await tools.exec_command({cmd:load("cmd")})',
  'if(new Set(["pwd","git status"]).has(load("cmd"))) await tools.exec_command({cmd:load("cmd")})',
  'if(load("run")==="cmd=>tools.exec_command({cmd})") await eval(load("run"))("pwd")',
  'const run=load("run");if(["cmd=>tools.exec_command({cmd})","cmd=>text(cmd)"].includes(run))await eval(run)("pwd")',
  'const cmd=load("cmd");if(["pwd","git status"].includes(cmd))await tools.exec_command({cmd});text(load("cmd"))',
  'const fn=load; if("pwd"===fn("cmd")) await tools.exec_command({cmd:load("cmd")})',
])('checks the literal guarded value without history %#', (source) => {
  const result = check(source);
  bunTest.expect(result.kind, result.message).toBe('allow');
});

bunTest.test.each([
  'if(load("cmd")==="pwd")await tools.exec_command({cmd:load("other")})',
  'if(load("cmd")!=="pwd")await tools.exec_command({cmd:load("cmd")})',
  'if(load("cmd")==="pwd")text("ok");await tools.exec_command({cmd:load("cmd")})',
  'if(load("cmd")==="pwd"){store("cmd","git reset --hard");await tools.exec_command({cmd:load("cmd")})}',
  'if(load("cmd")==="pwd"){store(load("key"),"git reset --hard");await tools.exec_command({cmd:load("cmd")})}',
  'if(load("cmd")=="pwd") await tools.exec_command({cmd:load("cmd")})',
  'if(["pwd","git reset --hard"].includes(load("cmd")))await tools.exec_command({cmd:load("cmd")})',
  'if(["pwd",,"git status"].includes(load("cmd")))await tools.exec_command({cmd:load("cmd")})',
  'if("pwd".includes(load("cmd")))await tools.exec_command({cmd:load("cmd")})',
  'if(["pwd"].includes(load("cmd")+""))await tools.exec_command({cmd:load("cmd")})',
  'if(load("run")==="cmd=>tools.exec_command({cmd})") await eval(load("run"))("cat .env")',
  'const run=load("run");if(["cmd=>text(cmd)","cmd=>tools.exec_command({cmd})"].includes(run))await eval(run)("git reset --hard")',
  'const fake=()=> "pwd"; if(fake("cmd")==="pwd")await tools.exec_command({cmd:load("cmd")})',
  'const cmd=load("cmd");if(["pwd"].includes(cmd))text(cmd);else await tools.exec_command({cmd})',
  'const cmd=load("cmd");if(!["pwd"].includes(cmd))text(cmd);await tools.exec_command({cmd})',
])('rejects incomplete proof or unsafe guarded operation %#', (source) => {
  bunTest.expect(check(source).kind).toBe('deny');
});
