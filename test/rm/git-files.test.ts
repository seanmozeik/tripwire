import * as bunTest from 'bun:test';
import { mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';

import { analyzeBash } from '../../src/lib/bash';
import { bashScopedRm } from '../../src/rules/bash-scoped-rm';

// `rm` of literal files in a Git repository loses no work when each file is untracked, ignored, or
// tracked and equal to HEAD. The fixture sits outside every temporary root, so the scope rule
// never accepts it and the Git state decides. Names and contents are fictional.

const root = path.join(import.meta.dir, `.fixture-rm-${process.pid}`);
const work = path.join(root, 'work');

const git = (...args: readonly string[]): void => {
  const result = Bun.spawnSync(
    [
      'git',
      '-c',
      'user.name=Fixture Author',
      '-c',
      'user.email=fixture@example.invalid',
      '-c',
      'commit.gpgsign=false',
      ...args,
    ],
    { cwd: work, stdout: 'pipe', stderr: 'pipe', env: { PATH: process.env['PATH'] ?? '' } },
  );

  if (result.exitCode !== 0) {
    throw new Error(`git ${args.join(' ')} failed: ${result.stderr.toString()}`);
  }
};

const write = (name: string, text: string): void => {
  mkdirSync(path.dirname(path.join(work, name)), { recursive: true });
  writeFileSync(path.join(work, name), text);
};

bunTest.beforeAll(() => {
  mkdirSync(work, { recursive: true });
  git('init', '--initial-branch=main');
  write('.gitignore', 'scratch-*.log\nbuild-output.txt\n');
  write('src/clean-one.ts', 'one\n');
  write('src/clean-two.ts', 'two\n');
  write('src/edited.ts', 'before\n');
  write('src/staged.ts', 'before\n');
  write('src/hidden.ts', 'before\n');
  write('src/Mixed.ts', 'before\n');
  git('add', '.');
  git('commit', '-m', 'chore: seed fixture');
  write('src/edited.ts', 'after\n');
  write('src/staged.ts', 'after\n');
  git('add', 'src/staged.ts');
  write('src/hidden.ts', 'after\n');
  git('update-index', '--skip-worktree', 'src/hidden.ts');
  write('src/untracked-note.ts', 'new\n');
  write('src/untracked-two.ts', 'new\n');
  write('scratch-a.log', 'log\n');
  write('build-output.txt', 'out\n');
  mkdirSync(path.join(work, 'src/folder'), { recursive: true });
  write('src/folder/inner.ts', 'inner\n');
  symlinkSync('clean-one.ts', path.join(work, 'src/link.ts'));
});

bunTest.afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

const rm = (command: string, cwd: string | null = work): string =>
  bashScopedRm(analyzeBash(command, { cwd }), {}).kind;

bunTest.describe('allows files that lose no work', () => {
  bunTest.test.each([
    'rm src/untracked-note.ts',
    'rm -f src/untracked-note.ts',
    'rm -fv src/untracked-note.ts',
    'rm -- src/untracked-note.ts',
    'rm src/untracked-note.ts src/untracked-two.ts',
    'rm scratch-a.log build-output.txt',
    'rm src/clean-one.ts',
    'rm src/clean-one.ts src/clean-two.ts src/untracked-note.ts',
    'rm -f src/missing-name.ts',
    'rm src/link.ts',
    'rm src/untracked-*.ts',
    'rm src/./clean-one.ts',
    'cd src && rm clean-one.ts untracked-note.ts',
    'cd src && echo done && rm clean-one.ts',
    `rm ${path.join(work, 'src/clean-one.ts')}`,
    `rm ${path.join(work, 'src/untracked-note.ts')}`,
  ])('%s', (command) => {
    bunTest.expect(rm(command)).toBe('allow');
  });
});

bunTest.describe('keeps blocking anything that can lose work', () => {
  bunTest.test.each([
    // A tracked file with an unstaged edit, a staged edit, or an edit that Git hides.
    ['tracked and edited', 'rm src/edited.ts'],
    ['tracked and staged', 'rm src/staged.ts'],
    ['tracked and hidden by skip-worktree', 'rm src/hidden.ts'],
    ['one edited file among clean ones', 'rm src/clean-one.ts src/edited.ts'],
    ['edited file after cd', 'cd src && rm clean-one.ts edited.ts'],
    ['edited file by absolute path', `rm ${path.join(work, 'src/edited.ts')}`],
    ['pattern that reaches an edited file', 'rm src/e*.ts'],
    ['another letter case of a tracked name', 'rm src/mixed.ts'],
    // Recursion, directories, wide patterns and Git internals.
    ['recursive flag', 'rm -r src/untracked-note.ts'],
    ['recursive force', 'rm -rf src/untracked-note.ts'],
    ['capital R', 'rm -R src/untracked-note.ts'],
    ['directory flag', 'rm -d src/folder'],
    ['directory operand', 'rm src/folder'],
    ['directory with a slash', 'rm src/folder/'],
    ['dot', 'rm .'],
    ['dot dot', 'rm ..'],
    ['a pattern across directories', 'rm */untracked-note.ts'],
    ['a recursive pattern', 'rm **/untracked-note.ts'],
    ['a pattern in a directory name', 'rm s*/untracked-note.ts'],
    ['everything here', 'rm *'],
    ['a file inside .git', 'rm .git/HEAD'],
    ['an unknown flag', 'rm --preserve-root=all src/untracked-note.ts'],
    ['a computed name', 'rm "$NAME"'],
    ['a computed directory', 'rm "$DIR/untracked-note.ts"'],
    ['a name from a command', 'rm $(ls src)'],
    [
      'a path outside every repository',
      `rm ${path.join(path.parse(root).root, 'zz-fixture-missing.txt')}`,
    ],
    ['a missing parent directory', 'rm gone/untracked-note.ts'],
  ])('%s', (_name, command) => {
    bunTest.expect(rm(command)).toBe('deny');
  });

  bunTest.test('an earlier command that can write a file voids the Git state', () => {
    for (const command of [
      'echo x > src/clean-one.ts; rm src/clean-one.ts',
      "sed -i '' 's/one/two/' src/clean-one.ts && rm src/clean-one.ts",
      'cp src/edited.ts src/clean-one.ts && rm src/clean-one.ts',
      'git checkout -- src/clean-one.ts && rm src/clean-one.ts',
      'git apply fix.patch && rm src/clean-one.ts',
      'git stash && rm src/clean-one.ts',
      'unknown-tool src/clean-one.ts && rm src/clean-one.ts',
      'for f in src/clean-one.ts; do rm $f; touch $f; done',
      'for f in a b; do rm src/clean-one.ts; echo x >> src/clean-one.ts; done',
    ]) {
      bunTest.expect([command, rm(command)]).toEqual([command, 'deny']);
    }
  });

  bunTest.test('the redirect of the rm itself voids the Git state', () => {
    bunTest.expect(rm('rm src/clean-one.ts > src/edited.ts')).toBe('deny');
  });

  bunTest.test('more than twenty-five files stay blocked', () => {
    const names = Array.from({ length: 26 }, (_unused, index) => `src/untracked-${index}.ts`);

    bunTest.expect(rm(`rm ${names.join(' ')}`)).toBe('deny');
  });

  bunTest.test('a relative path with an unknown working directory stays blocked', () => {
    bunTest.expect(rm('rm src/untracked-note.ts', null)).toBe('deny');
  });
});

bunTest.describe('later commands do not change the verdict unless a loop reorders them', () => {
  bunTest.test('a later command that writes after the rm is fine outside a loop', () => {
    bunTest.expect(rm('rm src/clean-one.ts && echo x > src/new-output.txt')).toBe('allow');
  });

  bunTest.test('read-only commands before the rm are fine', () => {
    bunTest
      .expect(
        rm('git status --short && git diff --stat && rm src/clean-one.ts src/untracked-note.ts'),
      )
      .toBe('allow');
  });
});
