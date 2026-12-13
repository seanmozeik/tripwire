import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';
import type { CodeLanguage } from '../../../src/lib/code/types';

const cwd = '/tripwire-policy-fixture';

const inspect = (language: CodeLanguage, code: string) =>
  decide({ hook_event_name: 'PreToolUse', cwd, tool_name: language, tool_input: { code } });

bunTest.test.each([
  ['python', 'import unicodedata,sys;print(unicodedata.unidata_version,sys.version)'],
  ['python', 'flags=["a","b"];print(dict.fromkeys(flags,False))'],
  [
    'python',
    'import json\nprint(callable(json.dumps), callable(lambda x: x),hasattr([], "append"))',
  ],
  ['javascript', 'const x=BigInt(42);console.log(x.toString())'],
  ['typescript', 'console.log(Deno.version.typescript,Deno.build.arch)'],
  ['javascript', 'const h=new Headers([["Accept","text/plain"]]);console.log(h.get("Accept"))'],
  [
    'javascript',
    'console.log(encodeURIComponent(decodeURIComponent("read%20me")),decodeURI(encodeURI("abc")))',
  ],
  ['javascript', 'console.log(new TextDecoder().decode(new TextEncoder().encode("abc")))'],
  [
    'javascript',
    'const fs=require("fs");const x=JSON.parse(fs.readFileSync("rows.json","utf8")); console.log(Object.assign({},x,{name:"ok"}))',
  ],
  ['javascript', 'console.log(require("fs").realpathSync("notes.txt"))'],
  [
    'javascript',
    `const fs=require("fs");Array.from(["a","b"],name=>\`\${name}.txt\`).forEach(p=>fs.readFileSync(p))`,
  ],
  ['javascript', 'const re=process.argv.length?/A/:/B/;console.log(re.test("a"))'],
  ['javascript', 'const k=process.argv.length?"HOME":"PATH";console.log(process.env[k])'],
  ['python', 'import sys,os\nkey="HOME" if sys.argv else "PATH"\nprint(os.environ[key])'],
  ['python', 'import os; print(os.path.realpath("notes.txt"))'],
] satisfies [CodeLanguage, string][])(
  'allow %s platform data operations %#',
  (language, source) => {
    const result = inspect(language, source);
    bunTest.expect(result.kind, result.message).toBe('allow');
  },
);

bunTest.test.each([
  ['python', 'import sys;print(hasattr(sys,"_getframe"))'],
  ['python', 'import os;print(dict.fromkeys(os.environ))'],
  ['python', 'print(callable(open(".env").read()))'],
  ['javascript', 'const h=new Headers(process.env);console.log(h.get("TOKEN"))'],
  ['javascript', 'console.log(decodeURIComponent(process.env.API_TOKEN))'],
  ['javascript', 'console.log(Object.assign({},process.env))'],
  [
    'javascript',
    'const fs=require("fs"),o={p:"ok"};Object.assign(o,{p:".env"});fs.readFileSync(o.p)',
  ],
  ['javascript', 'Object.assign(process.env,{NODE_OPTIONS:"--require x"})'],
  ['javascript', 'const fs=require("fs");Array.from(["a",".env"],name=>fs.readFileSync(name))'],
  ['javascript', 'const fs=require("fs");fs.readFileSync(fs.realpathSync(".env"))'],
  ['javascript', 'const k=process.argv.length?"HOME":"TOKEN";console.log(process.env[k])'],
  ['python', 'import sys,os\nkey="HOME" if sys.argv else "TOKEN"\nprint(os.environ[key])'],
  ['javascript', 'console.log(new TextEncoder().encode(require("fs").readFileSync(".env")))'],
] satisfies [CodeLanguage, string][])('deny %s platform data operations %#', (language, source) => {
  const result = inspect(language, source);
  bunTest.expect(result.kind, result.message).toBe('deny');
});
