import * as bunTest from 'bun:test';

import { decideBash } from '../../../src/dispatch';

const cwd = '/tripwire-policy-fixture';
const bun = "bun -e 'console.log(1)'";
const check = (cmd: string) => decideBash(cmd, {}, { cwd });

bunTest.test.each([
  `${bun}; printf x > report.txt`,
  `${bun} && printf x > notes.log`,
  `pwd && ${bun} || echo failed >> notes.log`,
  `echo hello; ${bun}\necho next >out`,
  `${bun} 2>&1; { echo result; } >output.json`,
  `${bun}; printf x > file; echo ok | cat >>file`,
])('a later redirect runs after foreground startup %#', (cmd) => {
  const result = check(cmd);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest
    .expect(check(cmd.replace('console.log(1)', 'await Bun.file(".env").text()')).kind)
    .toBe('deny');
});

bunTest.test.each([
  `echo x > bunfig.toml; ${bun}`,
  `echo x > bunfig.toml && ${bun}`,
  `${bun} >bunfig.toml`,
  `${bun} & printf x > bunfig.toml`,
  `${bun} | cat > bunfig.toml`,
  `{ ${bun}; } >bunfig.toml`,
  `while false; do ${bun}; printf x > bunfig.toml; done`,
  `for x in a b; do ${bun}; printf x > bunfig.toml; done`,
  `trap 'bun -e 1' EXIT; printf x > bunfig.toml`,
  `f(){ ${bun}; }; f; printf x > bunfig.toml; f`,
  `${bun}; echo x > bunfig.toml; ${bun}`,
  `${bun}; echo x > .env`,
])('competing, repeated and protected writes remain checked %#', (cmd) => {
  bunTest.expect(check(cmd).kind).toBe('deny');
});
