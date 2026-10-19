import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';
import { capitalizedLauncher, runtimeFamily } from '../../src/lib/code/interpreter/names';

const cwd = '/tripwire-policy-fixture';
const decide = (command: string): string => decideBash(command, {}, { cwd }).kind;

const JS = String.raw`'require("fs").writeFileSync(".env","x")'`;
const PY = String.raw`'open(".env","w").write("x")'`;

bunTest.test.each([
  ['Python3 -c', PY],
  ['PYTHON3 -c', PY],
  ['pYthon3 -c', PY],
  ['/usr/bin/Python3 -c', PY],
  ['python3.12 -c', PY],
  ['python3t -c', PY],
  ['python3.13t -c', PY],
  ['pythonw -c', PY],
  ['pypy3 -c', PY],
  ['pypy3.10 -c', PY],
  ['ipython -c', PY],
  ['Node -e', JS],
  ['NODE -e', JS],
  ['node22 -e', JS],
  ['node22.1 -e', JS],
  ['node.exe -e', JS],
  ['nodejs -e', JS],
  ['Bun -e', JS],
  ['BUN -p', JS],
  ['Tsx -e', JS],
  ['TSX -p', JS],
  ['ts-node -e', JS],
  ['Ts-Node -e', JS],
  ['bunx tsx -e', JS],
  ['Bunx tsx -e', JS],
  ['bun x tsx -e', JS],
  ['npx tsx -e', JS],
  ['Npx tsx -e', JS],
  ['pnpx tsx -e', JS],
  ['env Python3 -c', PY],
  ['env NODE -e', JS],
  ['time Python3 -c', PY],
  ['nice -n 5 Node -e', JS],
  ['timeout 5 Python3 -c', PY],
  ['command Python3 -c', PY],
  ['nohup Node -e', JS],
  ['stdbuf -oL Python3 -c', PY],
])('interpreter spelling does not skip inspection: %s', (head, source) => {
  bunTest.expect(decide(`${head} ${source}`), head).toBe('deny');
});

bunTest.test.each([
  ['python3.12 -c', 'print(1)'],
  ['Python3 -c', 'print(1)'],
  ['Node -e', 'console.log(1)'],
  ['node22 -e', 'console.log(1)'],
  ['nodejs -p', '1+1'],
  ['Bun -p', '1+1'],
])('a harmless source under a variant name stays allowed: %s', (head, source) => {
  bunTest.expect(decide(`${head} '${source}'`), head).toBe('allow');
});

bunTest.test.each([
  'Uv run python3 -c',
  'UV run python -c',
  'Mise exec -- python3 -c',
  'MISE x -- python3 -c',
  'Env python3 -c',
  'Sudo python3 -c',
  'Xargs python3 -c',
  'Timeout 5 python3 -c',
  'Npx tsx -e',
  'Poetry run python -c',
])('a capitalized launcher is refused because its child is not unwrapped: %s', (head) => {
  bunTest.expect(decide(`${head} 'print(1)'`), head).toBe('deny');
});

bunTest.test('family matching covers versions without catching unrelated names', () => {
  for (const name of ['python', 'python3', 'Python3.12', 'pypy3', 'ipython', 'pythonw']) {
    bunTest.expect(runtimeFamily(name), name).toBe('python');
  }

  for (const name of ['node', 'NODE', 'node22', 'nodejs', 'node.exe']) {
    bunTest.expect(runtimeFamily(name), name).toBe('node');
  }

  for (const name of ['nodemon', 'python-config', 'pythonista', 'bunyan', 'denobind', 'tsxx']) {
    bunTest.expect(runtimeFamily(name), name).toBeNull();
  }

  bunTest.expect(capitalizedLauncher('Mise')).toBe('mise');
  bunTest.expect(capitalizedLauncher('mise')).toBeNull();
  bunTest.expect(capitalizedLauncher('Unrelated')).toBeNull();
});

// Wrappers and unknown programs that start an interpreter pass the inline source on to it.
bunTest.test.each([
  "env python3 -c 'PY'",
  "env -i python3 -c 'PY'",
  "env A=1 python3 -c 'PY'",
  "nice python3 -c 'PY'",
  "nice -n 5 python3 -c 'PY'",
  "timeout 5 python3 -c 'PY'",
  "timeout -s KILL 5 python3 -c 'PY'",
  "time python3 -c 'PY'",
  "time -p python3 -c 'PY'",
  "xargs python3 -c 'PY'",
  "sudo python3 -c 'PY'",
  "sudo -u root python3 -c 'PY'",
  `sh -c "python3 -c 'open(\\".env\\",\\"w\\")'"`,
  "parallel python3 -c 'PY' ::: a",
  "command python3 -c 'PY'",
  "nohup python3 -c 'PY'",
  "stdbuf -oL python3 -c 'PY'",
  "setsid python3 -c 'PY'",
  "exec python3 -c 'PY'",
  "tmux new-session -d python3 -c 'PY'",
  "screen -dm python3 -c 'PY'",
  "pm2 start python3 -c 'PY'",
  "taskpolicy -b python3 -c 'PY'",
  "watchexec -- python3 -c 'PY'",
  "hyperfine python3 -c 'PY'",
  "npx --registry http://example.test python3 -c 'PY'",
])('a wrapper does not hide inline code: %s', (template) => {
  const command = template.replace('PY', 'open(".env","w").write("x")');

  bunTest.expect(decide(command), command).toBe('deny');
});

bunTest.test.each([
  "env python3 -c 'print(1)'",
  "nice python3 -c 'print(1)'",
  "timeout 5 python3 -c 'print(1)'",
  "time python3 -c 'print(1)'",
  "tmux new-session -d python3 -c 'print(1)'",
  'which python3',
  'echo python3 -c foo',
  'grep -c python3 file.txt',
  'git log --grep node -e x',
  'ls python3',
  'brew list node',
  'lsof -a -d cwd -c node -c bun -c python -c Python',
  'pgrep -f node',
])('wrapper and data-command neighbours stay allowed: %s', (command) => {
  bunTest.expect(['allow', 'ask']).toContain(decide(command));
});
