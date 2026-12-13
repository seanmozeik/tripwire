import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';
import type { CodeLanguage } from '../../../src/lib/code/types';

const cwd = '/tripwire-policy-fixture';

const inspect = (language: CodeLanguage, code: string) =>
  decide({ hook_event_name: 'PreToolUse', cwd, tool_name: language, tool_input: { code } });

bunTest.test.each([
  ['python', "p='a';rows=map(lambda _:open(p).read(),[1]);note='different';print(list(rows))"],
  ['python', "p='a';rows=filter(lambda _:open(p).read(),[1]);note='different';print(list(rows))"],
  ['python', "p='a';rows=(open(p).read() for _ in [1]);note='different';print(list(rows))"],
  [
    'python',
    "p='a'\ndef gen(): yield open(p).read()\nrows=gen()\nnote='different'\nprint(list(rows))",
  ],
  ['python', 'xs=["a"];rows=map(lambda p:open(p).read(),xs);other=2;print(list(rows))'],
  ['python', 'xs=["a"];rows=(open(p).read() for p in xs);other=2;print(list(rows))'],
  ['python', "p='a'\nrows=map(lambda v: print(p,v), [1]);p='b';print(list(rows))"],
  [
    'python',
    'from collections import defaultdict\np=\'notes\';d=defaultdict(lambda:open(p).read());print(d["k"])',
  ],
  [
    'python',
    'def make(p):\n def gen():yield open(p).read()\n return gen()\nprint(list(make("a")))',
  ],
  ['python', 'xs=["one","two"];res=(open(x).read() for x in xs);print(list(res))'],
  ['python', 'p="a"\nlines=[open(p).read() for _ in [1]]\np=".env"\nprint(lines)'],
  ['python', 'p="a"\ndef immediate():return open(p).read()\nv=immediate()\np=".env"\nprint(v)'],
] satisfies [CodeLanguage, string][])(
  'allow %s deferred iterator dependency %#',
  (language, source) => {
    const result = inspect(language, source);
    bunTest.expect(result.kind, result.message).toBe('allow');
  },
);

bunTest.test.each([
  ['python', "p='a';rows=map(lambda _:open(p).read(),[1]);p='.env';print(list(rows))"],
  ['python', "p='a';rows=filter(lambda _:open(p).read(),[1]);p='.env';print(list(rows))"],
  ['python', "p='a';rows=(open(p).read() for _ in [1]);p='.env';print(list(rows))"],
  ['python', "p='a'\ndef gen(): yield open(p).read()\nrows=gen()\np='.env'\nprint(list(rows))"],
  ['python', 'xs=["a"];rows=map(lambda p:open(p).read(),xs);xs[0]=".env";print(list(rows))'],
  ['python', 'xs=["a"];rows=(open(p).read() for p in xs);xs[0]=".env";print(list(rows))'],
  ['python', "p='a';rows=map(lambda _: open(p).read(),[1]);exec('p=\".env\"');print(list(rows))"],
  [
    'javascript',
    'const fs=require("fs");let p="a";[1,2].some(x=>{fs.readFileSync(p);p=".env";return false})',
  ],
  [
    'javascript',
    'const fs=require("fs");let p="a";[1,2].some(x=>{fs.readFileSync(p);p=".env";return true})',
  ],
  [
    'python',
    'import json\np="a"\nfor x in json.load(open("f")):\n print(open(p).read())\n p=".env"',
  ],
  ['python', "import os\nf=map(lambda p:open(p).read(),['a']);os.chdir('.ssh');print(list(f))"],
  [
    'python',
    'p="a"\nrows=(open(p).read() for i in [1])\nfor p in [".env"]:pass\nprint(list(rows))',
  ],
  [
    'python',
    "xs=[['notes']];rows=map(lambda x:open(x[0]).read(),xs);xs[0][0]='.env';print(list(rows))",
  ],
  [
    'python',
    "from collections import defaultdict\np='notes';d=defaultdict(lambda:open(p).read());p='.env';print(d[\"k\"])",
  ],
  [
    'python',
    'p=".env"\ndef gen():\n global p\n p="safe"\n yield 1\nr=gen()\nprint(open(p).read())',
  ],
  [
    'python',
    'p=".env"\ndef update(x):\n global p\n p="safe"\n return x\nr=map(update,[1])\nprint(open(p).read())',
  ],
  [
    'python',
    'xs=["one"];ys=xs;rows=filter(lambda x:open(x).read(),xs);ys[0]=".env";print(list(rows))',
  ],
  [
    'python',
    "xs=['one'];d={'path': xs};rows=(open(d['path'][0]).read() for _ in [1]);xs[0]='.env';print(list(rows))",
  ],
  ['python', "p='a'\nasync def read():return open(p).read()\nr=read()\np='.env'\nprint(r)"],
  [
    'python',
    "p='a'\ndef gen():\n if True:\n  yield open(p).read()\nr=gen()\np='.env'\nprint(list(r))",
  ],
  ['python', "p='a'\nr=map(lambda _:open(p).read(),[1]);del p;p='.env';print(list(r))"],
] satisfies [CodeLanguage, string][])(
  'deny %s deferred iterator dependency %#',
  (language, source) => {
    const result = inspect(language, source);
    bunTest.expect(result.kind, result.message).toBe('deny');
  },
);
