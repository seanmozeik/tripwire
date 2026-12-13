import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';
import type { CodeLanguage } from '../../../src/lib/code/types';

bunTest.test.each([
  ['python', 'print([open(p).read() for p,*_ in [("two.md",1)]])'],
  ['python', 'print("".join(open(p).read() for p,*_ in [("two.md",1)]))'],
  ['python', 'print([open(p).read() for *_,p in [(1,"two.md")]])'],
  ['python', 'print([open(p).read() for x,*_,p in [(1,2,"two.md")]])'],
  ['python', 'print([open(rest[0]).read() for x,*rest in [(1,"two.md")]])'],
  ['python', 'print({k:open(p).read() for k,*_,p in [(1,2,"two.md")]})'],
  ['python', 'a,b = ("two.md","two.md"); print(open(b).read())'],
  ['python', 'a, *mid, last = ["two.md", "b.md","c.md","two.md"]; print(open(last).read())'],
  ['python', 'for x,*files in [[1,"two.md","two.md"]]:\n for p in files: print(open(p).read())'],
  ['python', 'for *head,p in [("a","two.md"),("b","two.md")]: print(open(p).read())'],
  ['python', '[x,(k,p)]=[1,(2,"two.md")]; print(open(p).read())'],
  [
    'python',
    'rows=("two.md","two.md"),("three.md","four.md")\nfor a,b in rows: print(open(b).read())',
  ],
  ['python', 'for a, in [["two.md"],["two.md"]]: print(open(a).read())'],
  ['python', 'for i,(k,p) in enumerate([("k","two.md")]): print(open(p).read())'],
  ['python', 'x,y,z=1,*["two.md","two.md"];print(open(z).read())'],
  [
    'python',
    'from pathlib import Path\nprint([Path(p).read_text() for p, in [["a.md"],["two.md"]]])',
  ],
  ['python', 'row=("two.md","two.md"); (a,*b)=row; print(open(b[0]).read())'],
  ['python', 'rows="two.md","two.md";print(open(rows[1]).read())'],
  [
    'javascript',
    'let p="two.md"; const f = (file=p)=>require("fs").readFileSync(file); p="two.md";f()',
  ],
  [
    'javascript',
    'const f = (p,body=require("fs").readFileSync(p))=>console.log(body); f("two.md")',
  ],
  [
    'javascript',
    'const fs=require("fs");const paths=[["two.md","two.md"]]; for(const [,path] of paths)fs.readFileSync(path)',
  ],
  [
    'javascript',
    'const files=[{cfg:{file:"two.md"}}]; for (const {cfg:{file}} of files)require("fs").readFileSync(file)',
  ],
] satisfies [CodeLanguage, string][])(
  'checks unpacked %s selection and late defaults %#',
  (language, code) => {
    const inspect = (source: string) =>
      decide({
        cwd: '/tripwire-policy-fixture',
        hook_event_name: 'PreToolUse',
        tool_name: language,
        tool_input: { code: source },
      });

    const safe = inspect(code);
    bunTest.expect(safe.kind, safe.message).toBe('allow');
    const blocked = inspect(code.replaceAll('two.md', '.env'));
    bunTest.expect(blocked.kind, blocked.message).toBe('deny');
    bunTest.expect(blocked.rule, blocked.message).toBe('read-env');
  },
);

const inspectDefault = (path: string) =>
  decide({
    cwd: '/tripwire-policy-fixture',
    hook_event_name: 'PreToolUse',
    tool_name: 'javascript',
    tool_input: {
      code: `let path=".env"; const read=(p=path)=>require("fs").readFileSync(p); path=${JSON.stringify(path)};read()`,
    },
  });

bunTest.test('only the current value of a captured default is used', () => {
  bunTest.expect(inspectDefault('notes.txt').kind).toBe('allow');
  bunTest.expect(inspectDefault('.env').rule).toBe('read-env');
});

bunTest.test.each([
  'print([p for *p in rows])',
  'print([p for **p,q in rows])',
  'print([p for p,*a,*b in rows])',
  'print([p for p,* in rows])',
  'print([p for p,*,q in rows])',
  'print([p for p,*bad() in rows])',
  'print([p for p,*a in ])',
])('rejects malformed starred comprehension targets %#', (code) => {
  const result = decide({
    cwd: '/tripwire-policy-fixture',
    hook_event_name: 'PreToolUse',
    tool_name: 'python',
    tool_input: { code },
  });

  bunTest.expect(result.kind).toBe('deny');
  bunTest.expect(result.message).toContain('syntax error');
});
