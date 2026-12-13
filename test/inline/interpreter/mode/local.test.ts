import * as bunTest from 'bun:test';

import { decide } from '../../../../src/dispatch';

const check = (source: string, cmd = 'pwd', prefix = '', tail = '') =>
  decide({
    hook_event_name: 'PreToolUse',
    tool_name: 'functions.exec',
    cwd: '/tripwire-policy-fixture',
    tool_input: `${prefix}store("run",${JSON.stringify(source)});const call=eval(load("run"));text(await call(${JSON.stringify(cmd)}));${tail}`,
  });

bunTest.test.each([
  'async(cmd)=>{let r=await tools.exec_command({cmd});while(r.session_id){r=await tools.write_stdin({session_id:r.session_id,chars:""})}return r.output}',
  'async cmd=>{let output="";const result=await tools.exec_command({cmd});output+=result.output;return output}',
  'async(cmd)=>{const out=[];out.push(await tools.exec_command({cmd}));return out}',
  'async(cmd)=>{let rows=[];rows.push(await tools.exec_command({cmd}));text(rows)}',
  'async(cmd)=>{let count=1, out={};out[count]=await tools.exec_command({cmd});text(out)}',
  'cmd=>{const out={status:1};out.row=cmd;return tools.exec_command({cmd})}',
  'async(cmd)=>{for (let i=0;i<3;i++) text(await tools.exec_command({cmd}));}',
  '(async function(cmd){let r=await tools.exec_command({cmd});r=r.output;return r})',
  'cmd=>{cmd=cmd.trim();return tools.exec_command({cmd})}',
])('helper reassignments stay local: %s', (source) => {
  const decision = check(source);
  bunTest.expect(decision.kind, decision.message).toBe('allow');
  bunTest.expect(check(source, 'git reset --hard').kind).toBe('deny');
});

bunTest.test.each([
  'cmd=>{outside="pwd";return tools.exec_command({cmd})}',
  'cmd=>{const alias=out;alias.push(cmd);return tools.exec_command({cmd})}',
  'cmd=>{out[0]=cmd;return tools.exec_command({cmd})}',
  'cmd=>{let rows=[];rows=out;rows.push(cmd);return tools.exec_command({cmd})}',
  'cmd=>{let o={cmd};o.cmd="cat .env";return tools.exec_command(o)}',
  'cmd=>{let rows=[];if(cmd){rows=out}rows.push("pwd");return tools.exec_command({cmd})}',
  'cmd=>{out.push(cmd);return tools.exec_command({cmd})}',
  'cmd=>{if(cmd){let outside="pwd"}outside="pwd";return tools.exec_command({cmd})}',
  'cmd=>{let c="pwd";const r=Promise.resolve().then(()=>tools.exec_command({cmd:c}));c="git reset --hard";return r}',
  'async cmd=>{let r=await tools.exec_command({cmd});while(r.session_id){r=await tools.write_stdin({session_id:r.session_id,chars:"more"})}return r.output}',
  'cmd=>{let action="pwd";action="cat .env";return tools.exec_command({cmd:action})}',
  'cmd=>{const a=[];a.push("cat .env");return tools.exec_command({cmd:a[0]})}',
])('rejects unverified helper state or unsafe calls %#', (source) => {
  bunTest.expect(check(source, 'pwd', 'let outside="pwd";const out=[];').kind).toBe('deny');
});

bunTest.test('a local declaration cannot rescue an unsafe outer command', () => {
  bunTest
    .expect(
      check(
        'cmd=>{let other="pwd";other=cmd;return other}',
        'pwd',
        'let other="git reset --hard";',
        'await tools.exec_command({cmd:other})',
      ).kind,
    )
    .toBe('deny');
});
