import * as bunTest from 'bun:test';

import { decide, decideBash, type Config } from '../../../src';
import { analyzeCode } from '../../../src/lib/code/analyze';

const python = (source: string, config: Config = {}, cwd: string | null = null) =>
  decideBash(`python3 - <<'PY'\n${source}\nPY`, config, { cwd });

const run = (argv: readonly string[]) =>
  `import subprocess; subprocess.run(${JSON.stringify(argv)})`;

const codeMode = (cmd: string, config: Config = {}) =>
  decide(
    {
      hook_event_name: 'PreToolUse',
      tool_name: 'functions.exec',
      tool_input: `await tools.exec_command({cmd:${JSON.stringify(cmd)}})`,
      cwd: '',
    },
    config,
  );

const basic = ['gh', 'run', 'view', '42', '--repo', 'example/demo', '--json', 'status,url'];
const endpoint = 'repos/example/demo/contents/.github/workflows/ci.yml?ref=abc123';

const reads = [
  basic,
  [
    'gh',
    'run',
    'list',
    '--workflow',
    'Build files (Targets — A & B)',
    '--branch',
    'feature/task',
    '--limit',
    '5',
    '--repo=example/demo',
    '--json',
    'url',
  ],
  ['gh', 'run', 'list', '--repo', 'example/demo', '--event', 'push', '--limit', '3'],
  ['gh', 'pr', 'list', '-R', 'example/demo', '--state', 'closed', '-L', '1'],
  ['gh', 'pr', 'view', '--repo', 'example/demo', '100', '--json', 'files,title'],
  ['gh', 'issue', 'view', '2', '-R', 'example/demo'],
  ['gh', 'api', endpoint],
  ['gh', 'api', `/${endpoint}`, '--jq', '.content'],
  [
    'gh',
    'api',
    'repos/example/demo/commits/main',
    '-q',
    String.raw`{id: .sha[0:8], title: (.commit.message | split("\n")[0])}`,
  ],
];

bunTest.test.each(reads.map((argv) => ({ argv })))(
  'literal repository read without a local path %#',
  ({ argv }) => {
    const report = analyzeCode('python', run(argv), [], null);
    bunTest.expect(report.gap).toBeNull();
    bunTest.expect(report.operations.map((op) => op.cwd)).toEqual([null]);
    const result = python(run(argv));
    bunTest.expect(result.kind, result.message).toBe('allow');
    const js = `require("node:child_process").execFileSync("gh",${JSON.stringify(argv.slice(1))})`;
    bunTest.expect(decideBash(`node - <<'JS'\n${js}\nJS`, {}, { cwd: null }).kind).toBe('allow');
  },
);

const uncertain = [
  ['gh', 'pr', 'view', '1'],
  ['gh', 'pr', 'view', '-R', 'example/demo'],
  ['gh', 'run', 'view', '1', '--repo', 'host.example/org/repo'],
  ['gh', 'pr', 'view', '1', '--repo', '../demo'],
  ['gh', 'pr', 'view', '1', '--repo', 'example/demo', '--web'],
  [...basic, '-R', 'example/other'],
  [...basic, '--template', '@./local'],
  [...basic, '--', 'extra'],
  ['gh', 'run', 'list', '--repo', 'example/demo', '--workflow', '--web'],
  ['gh', 'run', 'download', '1', '--repo', 'example/demo'],
  ['gh', 'pr', 'merge', '1', '--repo', 'example/demo'],
  ['gh', 'api', 'repos/{owner}/{repo}/commits/main'],
  ['gh', 'api', 'repos/example/demo/../other'],
  ['gh', 'api', endpoint, '--method', 'DELETE'],
  ['gh', 'api', endpoint, '-F', 'data=@file'],
  ['gh', 'api', endpoint, '--input', './payload'],
  ['gh', 'api', endpoint, '--jq', 'include "local"; .content'],
  ['gh', 'api', endpoint, '--jq', 'env'],
  ['gh', 'api', endpoint, '--jq', 'input'],
  ['gh', 'api', endpoint, '-q', '.content', '-f', 'x=y'],
  ['./gh', ...basic.slice(1)],
  ['env', 'gh', ...basic.slice(1)],
  ['git', 'status'],
];

bunTest.test.each(uncertain.map((argv) => ({ argv })))(
  'does not infer a directory for other children %#',
  ({ argv }) => {
    const result = python(run(argv));
    bunTest.expect(result.kind).toBe('deny');
    bunTest.expect(result.message).toContain('working directory');
  },
);

const read = "gh run list --repo example/demo --workflow 'Both (A & B)' --json url,status";

bunTest.test('the same read is checked through a shell, Code Mode, and a configured rule', () => {
  const source = `import subprocess; subprocess.run(${JSON.stringify(read)},shell=True)`;
  const config = { blockedCommands: [{ pattern: 'gh run list', message: 'personal rule' }] };

  bunTest.expect(python(source).kind).toBe('allow');
  bunTest.expect(codeMode(read).kind).toBe('allow');

  for (const result of [
    python(source, config),
    codeMode(read, config),
    python(run(['gh', 'run', 'list', '--repo', 'example/demo']), config),
  ]) {
    bunTest.expect(result.kind).toBe('deny');
    bunTest.expect(result.message).toContain('personal rule');
  }
});

bunTest.test.each([
  `${read} > local`,
  `${read} < input`,
  `${read} && cat other`,
  `${read} | cat`,
  `${read} &`,
  `( ${read} )`,
  `GH_HOST=other ${read}`,
  `command ${read}`,
  'gh run list -R "$repo"',
  'gh run list -R example/demo --workflow "$(pwd)"',
  'gh run list -R example/demo --workflow *',
  'gh run list -R example/demo --workflow {a,b}',
])('requires one direct shell invocation %#', (cmd) => {
  bunTest.expect(codeMode(cmd).kind).toBe('deny');
  bunTest
    .expect(python(`import subprocess; subprocess.run(${JSON.stringify(cmd)},shell=True)`).kind)
    .toBe('deny');
});

bunTest.test.each([null, '', '.', 'relative', '/tmp\0suffix'])(
  'a child does not establish the parent directory %#',
  (cwd) => {
    const source = run(basic);
    bunTest.expect(python(source, {}, cwd).kind).toBe('allow');
    bunTest.expect(python(`${source}; open("/tmp/report.txt","w")`, {}, cwd).kind).toBe('allow');
    bunTest.expect(python(`${source}; open("report.txt","w")`, {}, cwd).kind).toBe('deny');
    bunTest
      .expect(analyzeCode('python', 'open("report.txt")', [], cwd).gap)
      .toContain('working directory');
    bunTest.expect(python(`${source}; open("/home/demo/.env")`, {}, cwd).kind).toBe('deny');
  },
);

bunTest.test('an unverified child choice blocks a known read', () => {
  const src = `import subprocess,sys\nsubprocess.run(${JSON.stringify(basic)} if sys.stdin.isatty() else ["gh","run","download","42"])`;
  bunTest.expect(python(src).kind).toBe('deny');
});
