import * as bunTest from 'bun:test';

import { decideBash } from '../../../src/dispatch';

const python = (code: string) =>
  decideBash(
    `python3 - <<'PY'\nimport itertools as it,random,secrets\nfrom collections import deque\n${code}\nPY`,
    {},
    { cwd: '/tripwire-policy-fixture' },
  );

bunTest.test.each([
  'for p in it.chain(["report"],["note"]):open(p)',
  'for p in it.chain.from_iterable([["report"],["note"]]):open(p)',
  'for p in it.islice(["report","note"],2):open(p)',
  'for p in it.islice(it.cycle(["report","note"]),2):open(p)',
  'for p in it.islice(it.repeat("note"),2):open(p)',
  'for p in it.repeat("note",2):open(p)',
  'for p,_ in it.product(["report","note"],[1,2]):open(p)',
  'for a,b in it.pairwise(["report","note"]):open(b)',
  'for a,b in it.combinations(["report","note"],2):open(b)',
  'for p in it.starmap(lambda d,f:d+f,[("dir/","report"),("dir/","note")]):open(p)',
  'for p in it.takewhile(lambda x:x!="stop",["report","note"]):open(p)',
  'for p in it.dropwhile(lambda x:x=="skip",["skip","note"]):open(p)',
  'for p in it.filterfalse(lambda x:x=="skip",["skip","note"]):open(p)',
  'open(random.choice(["one","note"]))',
  'open(secrets.choice(["one","note"]))',
  'open(random.Random().choice(["one","note"]))',
  'for p in random.sample(["one","note"],k=2):open(p)',
  'for p in random.choices(["one","note"],k=2):open(p)',
  'open(max(["a","note"]))',
  'open(min("x","note"))',
])('checks all candidates of a bounded iterator %#', (source) => {
  const result = python(source);
  bunTest.expect(result.kind, result.message).toBe('allow');
  const other = python(source.replace('note', '.env'));
  bunTest.expect(other.rule, other.message).toBe('read-env');
});

bunTest.test.each([
  'next(it.chain([a]))',
  'list({str(k):x for k,x in enumerate([a])}.values())[0]',
  'list(dict((str(i),x) for i,x in enumerate([a])).values())[0]',
  '[x for k,x in {str(i):item for i,item in enumerate([a])}.items()][0]',
  'tuple({"name":a}.values())[0]',
  '[*{"name":a}.items()][0][1]',
  'next(iter({"name":a}.values()))',
  'next(it.chain({"name":a}.values()))',
  'next(it.chain.from_iterable([[a]]))',
  'next(it.islice([a],1))',
  'next(it.islice(it.repeat(a),1))',
  'next(it.islice(it.cycle([a]),1))',
  'next(it.repeat(a,1))',
  'next(zip(it.repeat(a),[1]))[0]',
  'next(zip([a],it.count()))[0]',
  'next(it.compress([a],[1]))',
  'next(it.starmap(lambda x:x,[(a,)]))',
  'next(it.filterfalse(lambda x:False,[a]))',
  'next(it.product([a],[1]))[0]',
  'next(it.pairwise([a,a]))[0]',
  'next(it.combinations([a,a],1))[0]',
  'next(it.permutations([a,a],1))[0]',
  'next(it.zip_longest([], [0],fillvalue=a))[0]',
  'next(it.zip_longest([a], [0]))[0]',
  'next(next(iter(it.tee([a]))))',
  'next(it.groupby([a]))[0]',
  'next(it.accumulate([a]))',
  'random.choice([a])',
  'random.sample([a],1)[0]',
  'random.choices([a],k=1)[0]',
  'secrets.choice([a])',
  'deque([a]).popleft()',
  'sum([[a]],[])[0]',
  'sum([],a)',
])('tracks iterator selection of mutable elements %#', (expr) => {
  const prefix = `a=["note"]\nx=${expr}\n`;
  const safe = python(`${prefix}print(x)\nopen(a[0])`);
  bunTest.expect(safe.kind, safe.message).toBe('allow');
  bunTest.expect(python(`${prefix}x[0]=".env"\nopen(a[0])`).kind).toBe('deny');
});

bunTest.test.each([
  'list(it.islice(it.count(),None))',
  'list(it.islice(it.count(),0,None,2))',
  'list(it.islice(it.cycle([1]),int(input())))',
  'list(it.repeat(object="x"))',
  'list(it.chain(it.repeat("x"),["s"]))',
  'xs=["note"];it1=it.chain(xs);xs.append(".env");open(next(it1))',
  'xs=[["note"]];it1=it.chain.from_iterable(xs);xs[0].append(".env");open(next(it1))',
  'xs=["note"];it1=it.islice(it.cycle(xs),3);xs[0]=".env";open(next(it1))',
  'p="note";it1=it.starmap(lambda x:p,[(1,)]);p=".env";open(next(it1))',
  'print(list(it.filterfalse(lambda _:open(".env").read(),[1])))',
])('rejects unbounded iterators or changed inputs %#', (source) => {
  bunTest.expect(python(source).kind).toBe('deny');
});
