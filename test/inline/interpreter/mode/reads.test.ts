import * as bunTest from 'bun:test';

import { decide } from '../../../../src/dispatch';

const check = (source: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    tool_name: 'functions.exec',
    tool_input: source,
    cwd: '/tripwire-policy-fixture',
  });

bunTest.test.each([
  'text(await tools.clock__curr_time({}))',
  'const {clock__curr_time:now}=tools;text(await now({}))',
  'image((await tools.view_image({path:"/tmp/preview.png"})).image_url)',
  'for(const path of ["/tmp/a.png","/tmp/b.png"]){image(await tools.view_image({path}))}',
  'text((await tools.mcp__t3_code__orchestrator_capabilities({})).structuredContent.inheritedModel)',
  'text(await tools.mcp__t3_code__t3_thread_read({threadId:load("id"),limit:25,view:"activity"}))',
  'const t=await tools.mcp__t3_code__t3_thread_list({allProjects:true,limit:5});text(t.structuredContent.threads.map(x=>x.title))',
  'text(await tools.mcp__t3_code__t3_thread_search({query:"example",limit:3}))',
  'const q={repository:"owner/repo",number:42};const pr=await tools.mcp__t3_code__pull_request_read({...q,include:["checks","threads"]});text(pr.structuredContent.checks)',
  'text(await tools.mcp__codex_apps__github_get_commit_combined_status({repo_full_name:"owner/repo",commit_sha:"0123456789012345678901234567890123456789"}))',
])('recognizes the exact read and still checks sibling operations %#', (asyncSource) => {
  const source = `${asyncSource};await tools.exec_command({cmd:"pwd"})`;
  const result = check(source);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(check(source.replace('"pwd"', '"cat .env"')).kind).toBe('deny');
});

bunTest.test.each([
  'tools.view_image({path:"/tmp/.env"})',
  'tools.view_image({path:load("flag")?"/tmp/a.png":"/home/test/.ssh/id_rsa"})',
  'tools.view_image({path:load("image")})',
  'tools.view_image({path:"./relative.png"})',
  'tools.view_image({path:"/tmp/preview.png",cmd:"pwd"})',
  'tools.clock__curr_time({unknown:"x"})',
  'tools.mcp__t3_code__t3_thread_read({threadId:"test",environmentId:"remote"})',
  'tools.mcp__t3_code__t3_thread_send({threadId:"test",message:"text"})',
  'tools.mcp__other__t3_thread_read({threadId:"test"})',
  'tools.mcp__t3_code__t3_thread_search({...load("query")})',
  'tools.mcp__t3_code__pull_request_read({repository:"../repo",number:2})',
  'tools.mcp__t3_code__pull_request_read({repository:load("repo"),number:2})',
  'tools.mcp__t3_code__pull_request_read({repository:"owner/project",number:2,include:["arbitrary"]})',
  'tools.mcp__codex_apps__github_get_commit_combined_status({repo_full_name:"owner/project",commit_sha:load("sha")})',
  'const r=await tools.mcp__t3_code__t3_thread_read({threadId:"test"});await tools.exec_command({cmd:r.structuredContent.items[0].text})',
  'const r=await tools.clock__curr_time({});tools.exec_command({cmd:r.current_time})',
  'tools.mcp__t3_code__t3_thread_search({query:await tools.exec_command({cmd:"git reset --hard"})})',
])('denies unknown effects, unsafe reads and dynamic targets %#', (source) => {
  bunTest.expect(check(source).kind).toBe('deny');
});
