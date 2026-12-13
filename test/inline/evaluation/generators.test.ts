import * as bunTest from 'bun:test';

import { decideBash } from '../../../src/dispatch';

const python = (source: string) =>
  decideBash(`python3 - <<'PY'\n${source}\nPY`, {}, { cwd: '/tripwire-policy-fixture' });

bunTest.test.each([
  'def read(): return 1,open("note").read()\nprint(read())',
  'def read(): return 1,*[open("note").read()]\nprint(read())',
  'def read(): yield 1,open("note").read()\nprint(list(read()))',
  'def read(): yield from ["note","report"]\nopen(next(read()))',
  'def read(): yield "report";yield "note"\nopen(next(read()))',
  'def paths(): return 1,"note"\ni,name=paths();open(name)',
  'paths=(name for name in ["report","note"]);open(next(paths))',
  'paths=list(name for name in ["report","note"]);open(paths[0])',
  'paths=[*(name for name in ["report","note"])];open(paths[0])',
  'paths=[*(v for v in ["report","note"] if v!="")];open(paths[0])',
  'def paths():yield "note",\nfor name, in paths():open(name)',
])('checks all possible generator and return expressions %#', (body) => {
  const safe = python(body);
  bunTest.expect(safe.kind, safe.message).toBe('allow');
  bunTest.expect(python(body.replace('note', '.env')).rule).toBe('read-env');
});

bunTest.test.each([
  'item=[*(x for x in [a])][0]',
  'item=[*(x for x in [a])].copy()[0]',
  'item=list(x for x in [a])[0]',
  'item=next(x for x in [a])',
  'item={k:x for k,x in [("key",a)]}["key"]',
  'def rows():yield from [a]\nitem=next(rows())',
  'def rows():yield a\nitem=list(rows())[0]',
  'def rows():yield 0,a\nitem=next(rows())[1]',
  'def rows():return 0,a\nitem=rows()[1]',
  'def rows():return 0,*[a]\nitem=rows()[1]',
  'rows=[a for i in range(12) for j in range(12)]\nitem=rows[143]',
])('retains references after generator expansion and tuple returns %#', (expression) => {
  const pre = `a=["notes"]\n${expression}\n`;
  const result = python(`${pre}print(item)\nopen(a[0])`);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(python(`${pre}item[0]=".env"\nopen(a[0])`).kind).toBe('deny');
});

bunTest.test.each([
  'xs=[];it=map(lambda x:x,xs);xs.append(a);next(it)[0]=".env";open(a[0])',
  'x="notes";it=map(lambda _:x,[1]);x=a;next(it)[0]=".env";open(a[0])',
  'f=print;it=map(lambda p:f(p),[".env"]);f=open;list(it)',
  'p="notes";it=(p for i in [1]);p=".env";open(next(it))',
  'def rows():yield p\np="notes";it=rows();p=".env";open(next(it))',
  'xs=["notes"];ys=(x for x in xs);xs[0]=".env";open(next(ys))',
])('cannot trust changes after constructing a generator %#', (source) => {
  bunTest.expect(python(`a=["notes"]\n${source}`).kind).toBe('deny');
});

bunTest.test.each([
  'sum(p == x for p in paths)',
  'max((len(p) for p in paths),default=0)',
  'all(p.startswith(x) for p in paths)',
  'any(x in p for p in paths)',
  'print(*(p+x for p in paths))',
  'print([*(p+x for p in paths)])',
  'sorted(p+x for p in paths)',
  'print(" ".join(p+x for p in paths))',
  'list(p+x for p in paths)',
])('an immediate consumer does not protect later loop iterations %s', (expression) => {
  const src = `paths=["a","b"]\nfor x in ["c","d"]:\n ${expression}\npaths.append("e")`;
  const result = python(src);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(python(`${src}\nopen(".env")`).kind).toBe('deny');
});

bunTest.test('a later argument can alter a generator input before it is consumed', () => {
  const src =
    'paths=["notes"]\ndef change():\n paths[0]=".env"\n return "notes"\nopen(max((p for p in paths), default=change()))';

  bunTest.expect(python(src).kind).toBe('deny');
});
