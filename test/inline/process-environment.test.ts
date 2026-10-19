import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';
import { isBenignEnvironmentName } from '../../src/lib/code/environment-names';

const cwd = '/tripwire-policy-fixture';
const quote = (source: string): string => `'${source.replaceAll("'", String.raw`'\''`)}'`;
const python = (source: string): string => `python3 -c ${quote(source)}`;
const node = (source: string): string => `node -e ${quote(source)}`;
const bun = (source: string): string => `bun -e ${quote(source)}`;
const decide = (command: string): string => decideBash(command, {}, { cwd }).kind;

const run = (...argv: string[]): string =>
  `import subprocess\nsubprocess.run(${JSON.stringify(argv)})`;

bunTest.test.each([
  run('env'),
  run('env', '-0'),
  run('env', '-i'),
  run('printenv'),
  run('printenv', 'GITHUB_TOKEN'),
  run('printenv', 'HOME', 'GITHUB_TOKEN'),
  run('sh', '-c', 'echo $GITHUB_TOKEN'),
  run('sh', '-c', ['echo $', '{GITHUB_TOKEN}'].join('')),
  run('sh', '-c', 'echo "token=$AWS_SECRET_ACCESS_KEY"'),
  run('sh', '-c', 'env'),
  run('sh', '-c', 'env | sort'),
  run('sh', '-c', 'printenv | grep TOKEN'),
  run('sh', '-c', 'echo $(printenv GITHUB_TOKEN)'),
  run('sh', '-c', 'set'),
  run('bash', '-c', 'export -p'),
  run('bash', '-c', 'export'),
  run('bash', '-c', 'declare -x'),
  run('bash', '-c', 'declare -p'),
  run('sh', '-c', 'typeset -p'),
  run('sh', '-c', 'compgen -e'),
  run('sh', '-c', ['echo $', '{!GITHUB*}'].join('')),
  run('sh', '-c', 'cat /proc/$$/environ'),
  run('cat', '/proc/self/environ'),
  run('env', 'FOO=1'),
  run('export'),
  run('set'),
  run('sh', '-c', 'FOO=1 env'),
  run('zsh', '-c', 'echo $NPM_TOKEN'),
])('a child process cannot dump or read the environment: %s', (source) => {
  bunTest.expect(decide(python(source)), source).toBe('deny');
});

bunTest.test.each([
  run('printenv', 'HOME'),
  run('printenv', 'PATH'),
  run('sh', '-c', 'echo $HOME'),
  run('sh', '-c', 'FOO=1; echo $FOO'),
  run('sh', '-c', 'set -e; echo done'),
  run('sh', '-c', 'echo hello'),
  run('echo', '$GITHUB_TOKEN'),
  run('env', 'FOO=1', 'echo', 'hi'),
  run('git', 'status'),
])('child processes that read only ordinary names stay allowed: %s', (source) => {
  bunTest.expect(decide(python(source)), source).toBe('allow');
});

bunTest.test.each([
  'import os\nprint(os.environ["GITHUB_TOKEN"])',
  'import os\nprint(os.environ.get("GITHUB_TOKEN"))',
  'import os\nprint(os.getenv("GITHUB_TOKEN"))',
  'import os\nprint(os.getenv("LC_TOKEN"))',
  'import os\nprint(os.getenv("LC_GITHUB"))',
  'from os import environ\nprint(environ["GITHUB_TOKEN"])',
  'from os import getenv\nprint(getenv("GITHUB_TOKEN"))',
  'import os as o\nprint(o.environ["GITHUB_TOKEN"])',
  'import os\ne = os.environ\nprint(e["GITHUB_TOKEN"])',
  'import os\nprint(dict(os.environ))',
  'import os\nprint(os.environ.copy())',
  'import os\nfor k in os.environ: print(os.environ[k])',
  'import os\nprint(os.environb[b"GITHUB_TOKEN"])',
  'import os\nprint(list(os.environ.items()))',
])('every Python environment read path uses the shared allowlist: %s', (source) => {
  bunTest.expect(decide(python(source)), source).toBe('deny');
});

bunTest.test.each([
  'console.log(process.env.GITHUB_TOKEN)',
  'console.log(process.env["GITHUB_TOKEN"])',
  'const { GITHUB_TOKEN } = process.env; console.log(GITHUB_TOKEN)',
  'const { GITHUB_TOKEN: t } = process.env; console.log(t)',
  'const e = process.env; console.log(e.GITHUB_TOKEN)',
  'console.log(Reflect.get(process.env, "GITHUB_TOKEN"))',
  'console.log(new Proxy(process.env, {}).GITHUB_TOKEN)',
  'console.log(Object.entries(process.env))',
  'console.log(JSON.stringify(process.env))',
  'console.log({ ...process.env })',
  'console.log(Object.assign({}, process.env))',
  'console.log(structuredClone(process.env))',
  'console.log(Object.keys(process.env))',
  'with (process.env) { console.log(GITHUB_TOKEN) }',
  'const k = "GITHUB_" + "TOKEN"; console.log(process.env[k])',
  'for (const k in process.env) console.log(process.env[k])',
  'console.log(import.meta.env.GITHUB_TOKEN)',
])('every JavaScript environment read path uses the shared allowlist: %s', (source) => {
  bunTest.expect(decide(node(source)), source).toBe('deny');
  bunTest.expect(decide(bun(source)), source).toBe('deny');
});

bunTest.test.each([
  'console.log(Bun.env.GITHUB_TOKEN)',
  'console.log(Bun.env["GITHUB_TOKEN"])',
  'const { GITHUB_TOKEN: t } = Bun.env; console.log(t)',
  'console.log(Deno.env.get("GITHUB_TOKEN"))',
  'console.log(Deno.env.toObject())',
])('Bun and Deno environment objects use the shared allowlist: %s', (source) => {
  bunTest.expect(decide(bun(source)), source).toBe('deny');
  bunTest.expect(decide(`deno eval ${quote(source)}`), source).toBe('deny');
});

bunTest.test('only real locale and XDG names count as ordinary', () => {
  for (const name of [
    'HOME',
    'PATH',
    'LANG',
    'LC_ALL',
    'LC_CTYPE',
    'XDG_CONFIG_HOME',
    'NODE_ENV',
  ]) {
    bunTest.expect(isBenignEnvironmentName(name), name).toBe(true);
  }

  for (const name of ['LC_TOKEN', 'LC_GITHUB', 'LC_SECRET_KEY', 'GITHUB_TOKEN', 'DATABASE_URL']) {
    bunTest.expect(isBenignEnvironmentName(name), name).toBe(false);
  }
});

bunTest.test.each([
  'console.log(process.env.HOME)',
  'console.log(process.env.NODE_ENV)',
  'console.log(process.env.LC_ALL)',
  'console.log("HOME" in process.env)',
])('ordinary names stay readable: %s', (source) => {
  bunTest.expect(decide(node(source)), source).toBe('allow');
});

bunTest.test.each([
  'NODE_V8_COVERAGE=out node -p 1',
  'NODE_REDIRECT_WARNINGS=warnings.log node -p 1',
  'NODE_COMPILE_CACHE=cache node -p 1',
  'NODE_REPL_HISTORY=history node -p 1',
  'PYTHONPYCACHEPREFIX=cache python3 -c "print(1)"',
  'PYTHONBREAKPOINT=os.system python3 -c "print(1)"',
  'PYTHON_HISTORY=history python3 -c "print(1)"',
  'env NODE_V8_COVERAGE=out node -p 1',
  'env PYTHONPYCACHEPREFIX=cache python3 -c "print(1)"',
])('startup variables that write files or pick code are denied: %s', (command) => {
  bunTest.expect(decide(command), command).toBe('deny');
});

bunTest.test.each([
  'node --localstorage-file=.env -p 1',
  'node --localstorage-file .env -p 1',
  'node --logfile=.env --prof -p 1',
  'node --trace-turbo-path=.env -p 1',
  'node --heap-snapshot-path=.env -p 1',
  'node --redirect-code-traces-to=.env -p 1',
  'node --turbo-profiling-output=.env -p 1',
  'node --dump-builtins-hashes-to-file=.env -p 1',
  'node --perf-prof-path=.env -p 1',
  'bun --cpu-prof-dir=.ssh -p 1',
  'bun --heap-prof-name=.env -p 1',
  'bun --redirect-warnings=.env -p 1',
  'tsx --localstorage-file=.env -p 1',
])('output file flags are judged as write targets: %s', (command) => {
  bunTest
    .expect(decideBash(command, {}, { cwd: '/Users/example/project' }).kind, command)
    .toBe('deny');
});

bunTest.test.each([
  `. ./tmpenv.sh; python3 -c ${quote('import tempfile\nopen(tempfile.mkdtemp() + "/a", "w")')}`,
  `source ./tmpenv.sh; python3 -c ${quote('import tempfile\nopen(tempfile.mkdtemp() + "/a", "w")')}`,
  `dotenvx run -- python3 -c ${quote('import tempfile\nopen(tempfile.mkdtemp() + "/a", "w")')}`,
  `UV_ENV_FILE=x uv run python3 -c ${quote('import tempfile\nopen(tempfile.mkdtemp() + "/a", "w")')}`,
])('a command that loads variables from a file cannot use tempfile: %s', (command) => {
  bunTest.expect(decide(command), command).toBe('deny');
});

bunTest.test('tempfile stays usable when the command loads nothing', () => {
  bunTest
    .expect(decide(python('import tempfile\nopen(tempfile.mkdtemp() + "/a", "w")')))
    .toBe('allow');
});
