import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';
import type { CodeLanguage } from '../../../src/lib/code/types';

const cwd = '/tripwire-policy-fixture';

const inspect = (language: CodeLanguage, code: string) =>
  decide({ hook_event_name: 'PreToolUse', cwd, tool_name: language, tool_input: { code } });

bunTest.test.each([
  ['python', 'for i in range(4): print(open(f"logs/{i+1}.txt").read())'],
  ['python', 'files=["a","b","c"]\nfor i in range(2,-1,-1):print(open(files[i]).read())'],
  [
    'python',
    'from pathlib import Path\nfor i in range(2,8,2):print((Path("src") / str(i*5)).read_text())',
  ],
  ['python', 'for n in range(3):\n p="file" if n<3 else ".env"\n print(open(p).read())'],
  ['python', 'print(open("" or "notes").read())'],
  ['python', 'for n in range(4): print(open(["a","b","c","d"][3-n]).read())'],
  [
    'javascript',
    'const fs=require("fs");Array.from({length:3},(_,i)=>fs.readFileSync("file"+(i+1)))',
  ],
  [
    'javascript',
    'const fs=require("fs");Array.from({length:3},(_,i)=>i).map(n=>fs.readFileSync(["one","two","three"][n]))',
  ],
  [
    'javascript',
    'const fs=require("fs");Array.from({length:3},(_,i)=>fs.readFileSync(i<3?"notes":".env"))',
  ],
  ['javascript', 'const fs=require("fs");fs.readFileSync("notes"||".env")'],
  ['javascript', 'const fs=require("fs");fs.readFileSync(true&&"notes")'],
  [
    'javascript',
    'const fs=require("fs");const c="cat notes";fs.readFileSync(c.startsWith("git")||c.startsWith("cat")?"notes":".env")',
  ],
  ['javascript', 'const fs=require("fs");fs.readFileSync("notes"??".env")'],
  ['javascript', 'const fs=require("fs");fs.readFileSync("abc".length===3?"notes":".env")'],
  [
    'javascript',
    'const fs=require("fs");const names=["file-a","file-b"];fs.readFileSync(names[names.length-1])',
  ],
  ['python', 'files=["foo","bar"];print(open(files[len(files)-1]).read())'],
] satisfies [CodeLanguage, string][])('allow %s bounded index %#', (language, source) => {
  const result = inspect(language, source);
  bunTest.expect(result.kind, result.message).toBe('allow');
});

bunTest.test.each([
  ['python', 'for i in range(4): print(open(["a","b","c",".env"][i]).read())'],
  ['python', 'files=[".env","b","c"]\nfor i in range(2,-1,-1):print(open(files[i]).read())'],
  ['python', 'for n in range(4): print(open("ok" if n<3 else ".env").read())'],
  ['python', 'for n in range(4):print(open([".env","b","c","d"][3-n]).read())'],
  ['python', 'for n in range(4):print(open(["a","z","b","z","z","z",".env"][n*2]).read())'],
  ['python', 'print(open("" or ".env").read())'],
  ['python', 'print(open("safe" and ".env").read())'],
  ['python', 'import json;print(open(json.load(open("path")) or "notes").read())'],
  [
    'javascript',
    'const fs=require("fs");Array.from({length:3},(_,i)=>fs.readFileSync(["ok","notes",".env"][i]))',
  ],
  [
    'javascript',
    'const fs=require("fs");Array.from({length:4},(_,i)=>fs.readFileSync(i<3?"notes":".env"))',
  ],
  ['javascript', 'const fs=require("fs");fs.readFileSync(""||".env")'],
  ['javascript', 'const fs=require("fs");fs.readFileSync(true&&".env")'],
  ['javascript', 'const fs=require("fs");fs.readFileSync(".env"??"notes")'],
  [
    'javascript',
    'const fs=require("fs");const c="cat notes";fs.readFileSync(c.startsWith("git")||c.startsWith("cat")?".env":"notes")',
  ],
  [
    'javascript',
    'const fs=require("fs");const names=["one",".env"];fs.readFileSync(names[names.length-1])',
  ],
  ['python', 'names=["a",".env"];print(open(names[len(names)-1]).read())'],
  ['javascript', 'const fs=require("fs");fs.readFileSync(true?"safe":fs.readFileSync(".env"))'],
  ['javascript', 'const fs=require("fs");fs.readFileSync("notes"||fs.readFileSync(".env"))'],
] satisfies [CodeLanguage, string][])('deny %s bounded index %#', (language, source) => {
  const result = inspect(language, source);
  bunTest.expect(result.kind, result.message).toBe('deny');
});

bunTest.test.each([
  [
    'python',
    'def visit(n):\n print(open("notes" if n>0 else ".env").read())\n if n>0: visit(n-1)\nvisit(3)',
  ],
  [
    'python',
    'def visit(n):\n print(open([".env","notes","file"][n]).read())\n if n>0: visit(n-1)\nvisit(2)',
  ],
  [
    'javascript',
    'const fs=require("fs");const p=process.argv.length?".env":"notes"; fs.readFileSync(p)',
  ],
  ['python', 'import sys;print(open(".env" if len(sys.argv) else "notes").read())'],
  ['python', 'print(open(".env" if len("🙂")==1 else "notes").read())'],
  ['javascript', 'require("fs").readFileSync("🙂".length===2?".env":"notes")'],
] satisfies [CodeLanguage, string][])(
  'checks a recursive or runtime index in %s %#',
  (language, code) => {
    bunTest.expect(inspect(language, code).kind).toBe('deny');
  },
);
