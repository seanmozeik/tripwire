import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';

const inspect = (code: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    cwd: '/tripwire-policy-fixture',
    tool_name: 'javascript',
    tool_input: { code },
  });

bunTest.test.each([
  'const fs=require("fs"); fs.readFile("notes.txt","utf8",(err,body)=> { if(err) throw err; console.log(JSON.parse(body)) })',
  'import("node:fs/promises").then(fs=>fs.readFile("notes.txt","utf8")).then(body=>console.log(body.trim())).catch(e=>console.error(e.message))',
  'import("node:fs").then(({default:fs})=>console.log(fs.readFileSync("notes.txt","utf8")))',
  'const fs=require("fs"); fs.promises.readFile("notes.txt","utf8").then(text=>console.log(text)).finally(()=>console.log("done"))',
  'const fs=require("fs");const p="notes.txt"; fs.readFile(p, (err,buf)=>fs.writeFile("out.txt",buf,()=>console.log("ok")))',
  'let input=""; process.stdin.on("data",d=>input+=d).on("end",()=>console.log(JSON.parse(input)))',
  'let input=""; process.stdin.setEncoding("utf8"); process.stdin.on("data",d=>{input+=d}); process.stdin.on("end",()=>console.log(input.trim()))',
  'await new Promise(r=>setTimeout(r,2500)); console.log("ok")',
  'Promise.resolve("notes.txt").then(p=>require("fs").readFileSync(p)).then(x=>console.log(x.length))',
  'const files=await Promise.all(["notes.txt","more.txt"].map(async p=>p)); for(const p of files)console.log(require("fs").readFileSync(p))',
  'Promise.all(["notes.txt","more.txt"].map(async p=>p)).then(files=>files.map(p=>require("fs").readFileSync(p)))',
  'require("fs").readFile("notes.txt", (err,body)=> console.log(body.toString("utf8")))',
  'const f=async p=>{const fs=await import("node:fs/promises"); return await fs.readFile(p,"utf8")}; console.log((await f("notes.txt")).slice(0,100))',
  'const path="notes.txt";queueMicrotask(()=>require("fs").readFileSync(path))',
  'const fs=require("fs"); setTimeout(p=>console.log(fs.readFileSync(p)),0,"notes.txt")',
  'const f=async p=>p; f("notes.txt").then(p=>require("fs").readFileSync(p))',
  'const f = async () => console.log(1); await f()',
  'const fs=require("fs"); const output=[]; await Promise.all(["notes.txt","more.txt"].map(async p=>{const s=await fs.promises.readFile(p,"utf8");output.push(s)}));console.log(output)',
  'Promise.resolve(1).then(()=>{console.log("ok")},err=>console.log(err))',
  'const {readFile}=require("fs"); readFile("notes.txt","utf8",function(err,text){ if(err){ console.error(err); return; } console.log(text) })',
])('checks asynchronous operations %#', (code) => {
  const result = inspect(code);
  bunTest.expect(result.kind, result.message).toBe('allow');

  if (code.includes('notes.txt')) {
    const blocked = inspect(code.replaceAll('notes.txt', '.env'));
    bunTest.expect(blocked.kind, blocked.message).toBe('deny');
    bunTest.expect(blocked.rule, blocked.message).toBe('read-env');
  }
});

bunTest.test.each([
  'let p="notes.txt"; setTimeout(()=>require("fs").readFileSync(p),1); p=".env"',
  'let p=".env"; setTimeout(()=>{p="notes.txt"},1); require("fs").readFileSync(p)',
  'let p="notes.txt"; Promise.resolve(1).then(()=>require("fs").readFileSync(p)); p=".env"',
  'let p="notes.txt"; const f=async()=>{await Promise.resolve(1);require("fs").readFileSync(p)}; f();p=".env"',
  'const options={path:"notes.txt"}; const ref=options; queueMicrotask(()=>require("fs").readFileSync(options.path));ref.path=".env"',
  'const paths=["notes.txt"];queueMicrotask(()=>require("fs").readFileSync(paths[0]));paths[0]=".env"',
  'Promise.resolve("safe").catch(e=>require("fs").readFileSync(".env"))',
  'Promise.resolve("safe").finally(()=>require("fs").readFileSync(".env"))',
  'await new Promise(r=>setTimeout(()=>require("fs").readFileSync(".env"),2500))',
  'const fs=require("fs"); fs.readFile("notes.txt",(_err,data)=>fs.readFileSync(data))',
  'setTimeout(()=>require("fs").readFileSync("notes.txt"), 1); process.chdir("/")',
  'const p=Promise.resolve("notes.txt");require("fs").readFileSync(p)',
  'const fs=require("fs");const [a,b]=await Promise.all(["notes.txt",".env"]);fs.readFileSync(b)',
  'require("fs").readFile("notes.txt",{flag:"w"},()=>{})',
  'const f=()=>{require("fs").readFileSync(".env")}; setTimeout(f,0)',
  'const p={path:"a"};const alias=p;Promise.resolve(p).then(x=>require("fs").readFileSync(x.path));alias.path=".env"',
  'let p="a";const other=()=>{p=".env"};Promise.resolve().then(()=>require("fs").readFileSync(p));other()',
  'const fs=require("fs"); fs.readFile("notes.txt",(err,body)=>fs.writeFile(".env", body, ()=>{}))',
  'const fs=require("fs"); fs.promises.readFile("notes.txt").then(x=>fs.unlinkSync("/srv/source.txt"))',
  'process.stdin.on("end",()=>require("fs").readFileSync(".env"))',
  'Promise.resolve("foo").then(x=>x,()=>require("fs").readFileSync(".env"))',
  'const fs=require("fs");fs.readFileSync("notes.txt","utf8",()=>{})',
  'Promise.resolve({then:()=>require("fs").readFileSync(".env")})',
  'const p="notes.txt"; let v=p; Promise.resolve().then(()=>require("fs").readFileSync(v)); [v]=[".env"]',
])('does not trust a stale capture, mutable alias, or unchecked callback %#', (code) => {
  const result = inspect(code);
  bunTest.expect(result.kind, result.message).toBe('deny');
});
