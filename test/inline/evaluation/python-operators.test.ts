import * as bunTest from 'bun:test';

import { decideBash } from '../../../src/dispatch';

const python = (code: string) =>
  decideBash(
    `python3 - <<'PY'\nfrom pathlib import Path\nimport operator as op\n${code}\nPY`,
    {},
    { cwd: '/tripwire-policy-fixture' },
  );

bunTest.test.each([
  'p=Path("note");print(op.methodcaller("read_text")(p))',
  'p=Path("note");print(op.methodcaller("read_text",encoding="utf-8")(p))',
  'p=Path("note");print(op.attrgetter("read_text")(p)())',
  'p=Path("files/note");print(op.attrgetter("parent.parent")(p));open(op.attrgetter("name")(p))',
  'open(op.itemgetter("name")({"name":"note"}))',
  'open(op.getitem(["report","note"],-1))',
  'x,y=op.itemgetter(0,1)(["report","note"]);open(y)',
  'print(list(map(op.methodcaller("read_text"),[Path("report"),Path("note")])))',
  'for p in map(op.itemgetter(1),[("a","report"),("b","note")]): open(p)',
  'for p in map(lambda x:x,["report","note"]):open(p)',
  'for p in map(lambda x,y:x+y,["",""],["report","note"]):open(p)',
  'for p in filter(lambda p:p!="skip",["skip","note"]):open(p)',
  'for p in map(op.add,["",""],["report","note"]):open(p)',
])('resolves bounded operator callbacks and selections %#', (source) => {
  const ok = python(source);
  bunTest.expect(ok.kind, ok.message).toBe('allow');
  const bad = python(source.replace('note', '.env'));
  bunTest.expect(bad.kind, bad.message).toBe('deny');
});

bunTest.test.each([
  'op.methodcaller(input())(Path("note"))',
  'op.attrgetter(input())(Path("note"))',
  'op.attrgetter("__class__")(Path("note"))',
  'op.attrgetter("parent.__class__")(Path("note"))',
  'op.methodcaller("read_text")(Path(input()))',
  'op.methodcaller("read_text",encoding="custom")(Path("note"))',
  'op.methodcaller("unlink")(Path("/"))',
  'import os\nop.methodcaller("system","echo ok")(os)',
  'p="note";it=map(lambda x:p,[1]);p=".env";open(next(it))',
])('does not allow dynamic effects in operator factories %#', (source) => {
  bunTest.expect(python(source).kind).toBe('deny');
});

bunTest.test.each([
  'op.itemgetter("name")({"name":a})',
  'op.getitem([a],0)',
  'op.add([],[a])[0]',
  'op.mul([a],2)[0]',
  'next(map(op.itemgetter(0),[[a]]))',
  'next(map(lambda x,y:y,[0],[a]))',
  'next(map(lambda x:a,input()))',
])('keeps shared operator result %#', (expr) => {
  const prefix = `a=["note"];v=${expr};`;
  bunTest.expect(python(`${prefix}print(v);open(a[0])`).kind).toBe('allow');
  bunTest.expect(python(`${prefix}v[0]=".env";open(a[0])`).kind).toBe('deny');
});
