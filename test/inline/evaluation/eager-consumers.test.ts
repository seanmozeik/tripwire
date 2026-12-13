import * as bunTest from 'bun:test';

import { decideBash } from '../../../src/dispatch';

const inspect = (program: string) =>
  decideBash(`python3 - <<'PY'\n${program}\nPY`, {}, { cwd: '/tripwire-policy-fixture' });

bunTest.test.each([
  'seen=set()\nfor line in ["a.py x","b.py y"]:\n seen.update(t for t in line.split() if t.endswith(".py"))\nprint(sorted(seen))',
  'seen=set()\nfor p in ["ok","file"]:\n seen.update(open(p).read() for _ in [0])\np=".env"',
  'd={}\nfor p in ["a","b"]:\n d.update((k,p) for k in ["x","y"])\nprint(len(d))',
  'seen=[]\nfor p in ["ok","file"]:\n seen.extend((open(p).read() for _ in [0]))\np=".env"',
  'seen=set()\nfor p in ["m.py aa","n.py bb"]:\n if p:seen.update("test/"+t for t in p.split() if t.endswith(".py"))\nprint(sorted(seen))',
  'for path in ["a","b"]:\n values=frozenset(open(path).read() for _ in [0])\n print(len(values))',
  'seen=[]\nfor p in ["a","b"]:\n seen.extend(open(p).read() for _ in range(2))\nprint(len(seen))',
  'for tag in ["a","b"]:\n seen={"q"}.union(tag+s for s in ["1"])\n print(seen)',
  'seen={}\nfor p in ["file","a"]:\n seen.update((k,open(p).read()) for k in ["x","y"])\np=".env"',
  'seen=set()\nseen.update(p for p in ["x","y"])\nprint(seen)',
])('consumes built-in generator arguments during the current call %#', (program) => {
  const decision = inspect(program);
  bunTest.expect(decision.kind, decision.message).toBe('allow');
});

bunTest.test.each([
  'seen=set()\nfor p in ["ok",".env"]:\n seen.update(open(p).read() for _ in [0])',
  'seen=set()\np="safe"\nlater=(open(p).read() for _ in [0])\np=".env"\nseen.update(later)',
  'seen=set(["ok"])\na=seen\nseen.update(".env" if i==0 else open(next(iter(a))).read() for i in [0,1])',
  'a=["safe"]\nb=a\na.extend(".env" if i==0 else open(b[-1]).read() for i in [0,1])',
  'a={"p":"safe"}\nb=a\na.update(("p",".env" if i==0 else open(b["p"]).read()) for i in [0,1])',
  'r=["safe"]\na=[]\ndef tweak():\n a[-1][0]=".env"\n return r\na.extend(r if i==0 else tweak() for i in [0,1])\nopen(r[0])',
  'r=["safe"]\na={}\ndef tweak():\n a["p"][0]=".env"\n return r\na.update(("p",r if i==0 else tweak()) for i in [0,1])\nopen(r[0])',
  'seen=[]\nfor p in ["ok",".env"]:\n seen.extend(open(p).read() for _ in [0])',
  'seen=[]\nname="ok"\nrows=(open(name).read() for _ in [0])\nname=".env"\nseen.extend(rows)',
  'a={"p":"ok"}\ngetter=a.get\na.update(("p",".env" if i==0 else open(getter("p")).read()) for i in [0,1])',
  'a=["safe"]\nb={"target":a}\na.extend(".env" if i==0 else open(b["target"][-1]).read() for i in [0,1])',
  'a=set()\na.update(open(".env").read() for _ in [0])',
  's={"safe"}\ns.update(".env" for _ in range(2))\nfor p in s:open(p)',
  'a=["safe"]\ng=(open(p).read() for p in a)\na.extend(".env" for _ in [0])\nprint(list(g))',
])('does not trust a changed capture or a partially populated destination %#', (program) => {
  bunTest.expect(inspect(program).kind).toBe('deny');
});
