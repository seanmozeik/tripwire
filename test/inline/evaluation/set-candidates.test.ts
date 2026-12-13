import * as bunTest from 'bun:test';

import { decideBash } from '../../../src/dispatch';

const check = (source: string) =>
  decideBash(
    `python3 - <<'PY'\nfrom pathlib import Path\n${source}\nPY`,
    {},
    { cwd: '/tripwire-policy-fixture' },
  );

bunTest.test.each([
  'set([Path("notes")])',
  'frozenset({Path("notes")})',
  '{Path("notes")} | {Path("docs")}',
  '{Path("notes")} ^ {Path("docs")}',
  '{Path("notes")} - {Path(".env")}',
  '{Path("notes")}.difference({Path(".env")})',
  '{Path("notes")}.union({Path("a")},{Path("b")})',
  '{Path("notes")}.symmetric_difference({Path("a")})',
  '{Path("notes"),Path(".env")} & {Path("notes")}',
  '{Path("notes"),Path(".env")}.intersection({Path("notes")})',
])('tracks every possible immutable set element in %s', (expr) => {
  const source = `files=${expr}\nfor f in files:print(f.read_bytes())`;
  const result = check(source);
  bunTest.expect(result.kind, result.message).toBe('allow');
});

bunTest.test.each([
  'files={Path("notes")} | {Path(".env")}',
  'files={Path("notes")} ^ {Path(".env")}',
  'files={Path("notes"),Path(".env")} - {Path("notes")}',
  'files={Path("notes"),Path(".env")}.difference({Path("notes")})',
  'files=files.union({Path("ok")},{Path(".env")})',
  'files=files.symmetric_difference({Path(".env")})',
  'files={Path(".env"),Path("notes")} & {Path(".env")}',
  'files={Path(".env"),Path("notes")}.intersection({Path(".env")})',
  'alias=files\nalias.add(Path(".env"))',
  'alias=files\nalias.update({Path(".env")})',
  'alias=files\nalias |= {Path(".env")}',
  'files=files.union(set([Path(input())]))',
  'files=files.union({Path("notes") if input() else Path(".env")})',
])('set operations retain dangerous or unverified paths in %s', (stmt) => {
  const source = `files=set([Path("notes")])\n${stmt}\nfor f in files:print(f.read_bytes())`;
  bunTest.expect(check(source).kind).toBe('deny');
});
