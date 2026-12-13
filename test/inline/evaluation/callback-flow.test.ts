import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';
import type { CodeLanguage } from '../../../src/lib/code/types';

const cwd = '/tripwire-policy-fixture';

const inspect = (language: CodeLanguage, code: string) =>
  decide({ hook_event_name: 'PreToolUse', cwd, tool_name: language, tool_input: { code } });

bunTest.test.each([
  ['javascript', 'var p="a";{var p="notes"} require("fs").readFileSync(p)'],
  ['javascript', 'var p="a";if(process.argv.length){var p="notes"} require("fs").readFileSync(p)'],
  [
    'javascript',
    'var p="notes";function f(){var p=".env";return p}f();require("fs").readFileSync(p)',
  ],
  ['javascript', 'var p="notes";{let p=".env";console.log(p)} require("fs").readFileSync(p)'],
  [
    'javascript',
    'function f(){if(true){var p="a"}else{var p="b"}return p}require("fs").readFileSync(f())',
  ],
  ['javascript', 'var p; p="notes";require("fs").readFileSync(p)'],
  [
    'javascript',
    'const fs=require("fs");let p=".env";[1,2].some(i=>{p=i===1?"a":"b";return i===1});fs.readFileSync(p)',
  ],
  [
    'javascript',
    'const fs=require("fs");let p="notes";[1,2].find(i=>{p=i===1?"a":"b";return i===1});fs.readFileSync(p)',
  ],
  [
    'javascript',
    'const fs=require("fs");let p="notes";[1,2].findLast(i=>{p=i===1?"a":"b";return i===2});fs.readFileSync(p)',
  ],
  [
    'javascript',
    'const fs=require("fs");let p="notes";[1,2].every(i=>{p=i===1?"a":"b";return i===2});fs.readFileSync(p)',
  ],
  [
    'javascript',
    'const fs=require("fs");let p="notes";let paths=["one","two"];paths.findLastIndex(v=>{fs.readFileSync(v);return true});fs.readFileSync(p)',
  ],
] satisfies [CodeLanguage, string][])(
  'allow %s function scope and early callbacks %#',
  (language, source) => {
    const result = inspect(language, source);
    bunTest.expect(result.kind, result.message).toBe('allow');
  },
);

bunTest.test.each([
  ['javascript', 'var p="notes";{var p=".env"}require("fs").readFileSync(p)'],
  ['javascript', 'var p="notes";for(let i=0;i<1;i++){var p=".env"} require("fs").readFileSync(p)'],
  [
    'javascript',
    'var p="notes";if(process.argv.length){var p=".env"} require("fs").readFileSync(p)',
  ],
  ['javascript', 'var p="notes";for(const x of [".env"]){var p=x} require("fs").readFileSync(p)'],
  [
    'javascript',
    'const fs=require("fs");let p=".env";[true,false].some(x=>{p=x?".env":"ok";return x});fs.readFileSync(p)',
  ],
  [
    'javascript',
    'const fs=require("fs");let p=".env";[1,2].find(i=>{p=i===1?".env":"ok";return i===1});fs.readFileSync(p)',
  ],
  [
    'javascript',
    'const fs=require("fs");let p=".env";[1,2].findLast(i=>{p=i===1?".env":"ok";return i===1});fs.readFileSync(p)',
  ],
  [
    'javascript',
    'const fs=require("fs");let p=".env";[1,2].every(i=>{p=i===1?".env":"ok";return i>1});fs.readFileSync(p)',
  ],
  ['javascript', 'var p="notes";{var [p]=[".env"]} require("fs").readFileSync(p)'],
  ['javascript', 'var p="notes";{var {p}={p:".env"}} require("fs").readFileSync(p)'],
  [
    'javascript',
    'const p="notes";function f(){const s=p||".env";var p="notes";return s}require("fs").readFileSync(f())',
  ],
  ['javascript', 'function f(){var p="safe";{var p=".env"}require("fs").readFileSync(p)}f()'],
  [
    'javascript',
    'const fs=require("fs");let p="ok";[1,2].findLastIndex(i=>{p=i===2?".env":"notes";return i===2});fs.readFileSync(p)',
  ],
  [
    'javascript',
    'const fs=require("fs");let p=".env";const change=()=>{p="safe"};[].forEach(()=>change());fs.readFileSync(p)',
  ],
  [
    'javascript',
    'const fs=require("fs");let p=".env";const change=()=>{p="safe"};JSON.parse(fs.readFileSync("numbers")).forEach(()=>change());fs.readFileSync(p)',
  ],
  [
    'javascript',
    'const fs=require("fs");let p="ok";[1,2].findLast(i=>{fs.readFileSync(p);p=i===2?".env":"ok";return false})',
  ],
] satisfies [CodeLanguage, string][])(
  'deny %s function scope and early callbacks %#',
  (language, source) => {
    const result = inspect(language, source);
    bunTest.expect(result.kind, result.message).toBe('deny');
  },
);
