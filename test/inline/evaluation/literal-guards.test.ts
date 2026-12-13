import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';
import type { CodeLanguage } from '../../../src/lib/code/types';

const cwd = '/tripwire-policy-fixture';

const inspect = (language: CodeLanguage, code: string) =>
  decide({ hook_event_name: 'PreToolUse', cwd, tool_name: language, tool_input: { code } });

bunTest.test.each([
  ['python', 'import sys\nfor p in sys.stdin:\n if p in ("a","b"): print(open(p).read())'],
  [
    'python',
    'import json\nfor p in json.load(open("files.json")):\n if p not in ["one","two"]: continue\n print(open(p).read())',
  ],
  [
    'python',
    'import json\nfor p in json.load(open("files.json")):\n if p=="a" or p=="b":print(open(p).read())',
  ],
  [
    'python',
    'import subprocess,json\nfor cmd in json.loads(open("commands").read()):\n if cmd in {"git status","git diff"}: subprocess.run(cmd,shell=True)',
  ],
  [
    'javascript',
    'const fs=require("fs");const x=JSON.parse(fs.readFileSync("files.json"));for(const p of x)if(p==="notes"||p==="other") fs.readFileSync(p)',
  ],
  [
    'javascript',
    'const fs=require("fs");for(const p of JSON.parse(fs.readFileSync("files.json"))){if(p!=="notes"&&p!=="file")continue;console.log(fs.readFileSync(p))}',
  ],
  [
    'javascript',
    'const fs=require("fs");const p=fs.readFileSync("filename","utf8");if("notes"===p){fs.readFileSync(p)}else console.log(p)',
  ],
  [
    'python',
    'import json\nfor obj in json.load(open("file")):\n if hasattr(obj,"__len__"):print(len(obj))',
  ],
] satisfies [CodeLanguage, string][])('allow %s literal guard %#', (language, source) => {
  const result = inspect(language, source);
  bunTest.expect(result.kind, result.message).toBe('allow');
});

bunTest.test.each([
  ['python', 'import sys\nfor p in sys.stdin:\n if p in ("a",".env"): print(open(p).read())'],
  [
    'python',
    'import json\nfor p in json.load(open("files.json")):\n if p not in ["one",".env"]: continue\n print(open(p).read())',
  ],
  [
    'python',
    'import json\nfor p in json.load(open("files.json")):\n if p=="a" or p==".env":print(open(p).read())',
  ],
  [
    'python',
    'import subprocess,json\nfor cmd in json.loads(open("commands").read()):\n if cmd in {"git status","git reset --hard"}: subprocess.run(cmd,shell=True)',
  ],
  [
    'javascript',
    'const fs=require("fs");for(const p of JSON.parse(fs.readFileSync("files.json")))if(p==="notes"||p===".env") fs.readFileSync(p)',
  ],
  [
    'javascript',
    'const fs=require("fs");for(const p of JSON.parse(fs.readFileSync("files.json"))){if(p!=="notes"&&p!==".env")continue;fs.readFileSync(p)}',
  ],
  [
    'javascript',
    'const fs=require("fs");const p=fs.readFileSync("filename","utf8");if(p==="notes")console.log(p);else fs.readFileSync(p)',
  ],
  [
    'javascript',
    'const fs=require("fs");const p=fs.readFileSync("filename","utf8");if(p=="notes")fs.readFileSync(p)',
  ],
  [
    'javascript',
    'const fs=require("fs");const p=fs.readFileSync("filename","utf8");if(p==="notes"||process.argv.length)fs.readFileSync(p)',
  ],
  [
    'python',
    'import sys\nfor p in sys.stdin:\n if p in ("a","b"):\n  p=".env"\n  print(open(p).read())',
  ],
  [
    'python',
    'import sys\nfor p in sys.stdin:\n if p in ("a","b"): print(p)\n print(open(p).read())',
  ],
  [
    'python',
    'import sys\nfor p in sys.stdin:\n if p in ("a",open("source").read()): print(open(p).read())',
  ],
  ['python', 'import sys\nprint(hasattr(sys,"__len__"))'],
] satisfies [CodeLanguage, string][])('deny %s literal guard %#', (language, source) => {
  const result = inspect(language, source);
  bunTest.expect(result.kind, result.message).toBe('deny');
});
