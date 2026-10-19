import * as bunTest from 'bun:test';
import { writeFileSync } from 'node:fs';
import path from 'node:path';

import { decideGit, makeRepo, runGit } from '../support/git-fixture';

// Git commands that agents run all the time and that earlier builds refused or asked about. The
// test home is outside every temporary root. Names are fictional.
const home = '/tripwire-home-fixture';
const savedHome = process.env['HOME'];

bunTest.beforeAll(() => {
  process.env['HOME'] = home;
});

bunTest.afterAll(() => {
  process.env['HOME'] = savedHome;
});

const dirty = (): { dir: string; top: string } => {
  const { dir, top } = makeRepo();
  writeFileSync(path.join(dir, 'alpha.txt'), 'alpha changed\n');

  return { dir, top };
};

const kindIn = (dir: string, command: string): string => decideGit(command, dir).kind;

bunTest.describe('git format-patch output directory', () => {
  bunTest.test('allows projects under ~/dev and agent scratch directories', () => {
    const { dir } = makeRepo();

    for (const target of [
      `${home}/dev/other.wt/.tmp/patches`,
      `${home}/dev/other/.git.feature-x/out`,
      `${home}/.claude/jobs/abc123/tmp/patches`,
      `${home}/.claude/projects/example/patches`,
    ]) {
      const command = `git format-patch -o ${target} HEAD~1`;
      bunTest.expect([command, kindIn(dir, command)]).not.toEqual([command, 'deny']);
    }
  });

  bunTest.test('keeps repository metadata, settings and other homes denied', () => {
    const { dir } = makeRepo();

    for (const target of [
      `${home}/dev/other/.git/hooks`,
      `${home}/dev/other/.git`,
      `${home}/dev`,
      `${home}/dev/other/../../.ssh`,
      `${home}/.claude`,
      `${home}/.claude/hooks`,
      `${home}/.claude/settings.d`,
      `${home}/.claude/jobs/../hooks`,
      `${home}/.ssh`,
      '/etc',
    ]) {
      const command = `git format-patch -o ${target} HEAD~1`;
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'deny']);
    }
  });
});

bunTest.describe('git apply of a patch this command saved', () => {
  bunTest.test('allows reversing and restoring a patch saved from git diff', () => {
    const { dir, top } = dirty();
    const patch = path.join(top, 'saved.diff');

    for (const command of [
      `git diff alpha.txt > ${patch} && git apply -R ${patch} && git apply ${patch}`,
      `git diff -- alpha.txt > ${patch} && git apply -R ${patch}`,
      `git show HEAD > ${patch} && git apply -R ${patch}`,
      `git format-patch --stdout HEAD~1 > ${patch} && git apply -R ${patch}`,
      `git diff alpha.txt > saved.diff && git apply -R saved.diff`,
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'allow']);
    }
  });

  bunTest.test('allows applying a patch after an accepted --check in the same direction', () => {
    const { dir, top } = dirty();
    const patch = path.join(top, 'other.diff');

    for (const command of [
      `git apply -R --check ${patch} && git apply -R ${patch}`,
      `git apply --check ${patch} && git apply ${patch}`,
      `git apply -R --check ${patch}`,
      `git apply --stat ${patch}`,
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'allow']);
    }
  });

  bunTest.test('keeps asking for an unknown patch, another direction or a conflict mode', () => {
    const { dir, top } = dirty();
    const patch = path.join(top, 'unknown.diff');
    const saved = path.join(top, 'saved.diff');

    for (const command of [
      `git apply -R ${patch}`,
      `git apply --check ${patch} && git apply -R ${patch}`,
      `git apply -R --check ${patch} && git apply -R ${path.join(top, 'else.diff')}`,
      `git diff > ${saved} && git apply -R ${patch}`,
      `git diff > ${saved} && git apply --3way -R ${saved}`,
      `git diff > ${saved} && git apply --reject ${saved}`,
      `git diff > ${saved} && git apply --index -R ${saved}`,
      `git apply --index ${patch}`,
      `echo x > ${saved} && git apply -R ${saved}`,
      `git apply -R ${saved}; git diff > ${saved}`,
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'ask']);
    }
  });
});

bunTest.describe('git branch -f', () => {
  bunTest.test('allows creating a backup branch that does not exist yet', () => {
    const { dir } = makeRepo();

    for (const command of [
      'git branch -f backup/before-rewrite HEAD',
      'git branch --force backup/before-rewrite HEAD~1',
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'allow']);
    }
  });

  bunTest.test('asks for an existing branch and denies a protected one', () => {
    const { dir } = makeRepo();

    for (const command of ['git branch -f shared HEAD', 'git branch -f topic HEAD~1']) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'ask']);
    }

    for (const command of ['git branch -f main HEAD', 'git branch -M main', 'git branch -f main']) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'deny']);
    }

    for (const command of ['git branch -M backup/new', 'git branch -C backup/new']) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'ask']);
    }
  });
});

bunTest.describe('git config --get-regexp of one branch section', () => {
  const { dir } = makeRepo();

  bunTest.test('allows a branch name with slash, dash, digits and escaped dots', () => {
    for (const command of [
      String.raw`git config --get-regexp '^branch\.person/pr1234-text-publication-20260101\.'`,
      String.raw`git config --get-regexp '^branch\.feature/a-b\.1\.'`,
      String.raw`git config --get-regexp '^branch\.'`,
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'allow']);
    }
  });

  bunTest.test('keeps credential, url and unanchored patterns denied', () => {
    for (const command of [
      String.raw`git config --get-regexp '^credential\.'`,
      String.raw`git config --get-regexp '^url\.'`,
      String.raw`git config --get-regexp '^remote\.origin\.url'`,
      String.raw`git config --get-regexp 'branch\.x'`,
      String.raw`git config --get-regexp '^branch|credential'`,
      String.raw`git config --get-regexp '^branch\.x\.(a|b)'`,
      String.raw`git config --get-regexp '^branch\.x\.' --show-origin`,
      String.raw`git config --get-regexp '^branch\.x\.' --file /etc/gitconfig`,
      'git config --list',
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'deny']);
    }
  });
});

bunTest.describe('git archive of a revision named by git rev-parse', () => {
  bunTest.test('allows a reference to the output of git rev-parse on a literal revision', () => {
    const { dir } = makeRepo();

    for (const command of [
      'full=$(git rev-parse HEAD~1); git archive $full alpha.txt',
      'C=.; full=$(git -C $C rev-parse HEAD~1); git -C $C archive "$full" alpha.txt',
      `full=$(git rev-parse HEAD~1); git archive \${full} alpha.txt`,
      'full=$(git rev-parse HEAD~1); git log -1 --format="%ci %s" $full; git archive $full alpha.txt',
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'allow']);
    }
  });

  bunTest.test('keeps other computed arguments denied', () => {
    const { dir } = makeRepo();

    for (const command of [
      'full=$(git rev-parse HEAD); git fetch $full',
      'full=$(git rev-parse HEAD); git ls-remote $full',
      'full=$(cat opts.txt); git archive $full alpha.txt',
      'full=$(git rev-parse --abbrev-ref HEAD); git archive $full alpha.txt',
      'full=$(git rev-parse -- --exec=sh); git archive $full alpha.txt',
      'git archive $opts alpha.txt',
      'full=$(git rev-parse HEAD); git archive --exec=sh $full',
      'full=$(git rev-parse HEAD); git archive --remote=ext::sh $full',
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'deny']);
    }
  });
});

bunTest.describe('git apply that only narrows or that reverses cleanly', () => {
  bunTest.test('allows --include and --exclude, which only restrict the files applied', () => {
    const { dir, top } = makeRepo();
    const patch = path.join(top, 'one.diff');

    for (const command of [
      `git apply --exclude=alpha.txt ${patch}`,
      `git apply --binary --whitespace=nowarn --exclude=alpha.txt --exclude=beta.txt ${patch}`,
      `git apply --include=alpha.txt ${patch}`,
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'allow']);
    }

    for (const command of [
      `git apply --directory=elsewhere ${patch}`,
      `git apply --unsafe-paths ${patch}`,
      `git apply ${patch} -`,
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'ask']);
    }
  });

  bunTest.test('allows reversing a saved patch file that the check accepts in the tree', () => {
    const { dir, top } = dirty();
    const patch = path.join(top, 'earlier.diff');
    const other = path.join(top, 'stale.diff');
    writeFileSync(patch, `${runGit(dir, 'diff')}\n`);
    writeFileSync(other, 'not a patch\n');

    bunTest.expect(kindIn(dir, `git apply -R ${patch}`)).toBe('allow');
    bunTest.expect(kindIn(dir, `git -C ${dir} apply -R ${patch}`)).toBe('allow');
    bunTest.expect(kindIn(dir, `git apply -R ${other}`)).toBe('ask');
    bunTest.expect(kindIn(dir, `git apply -R --3way ${patch}`)).toBe('ask');
    bunTest.expect(kindIn(dir, `git apply -R --index ${patch}`)).toBe('ask');
    bunTest.expect(kindIn(dir, `echo x > beta.txt && git apply -R ${patch}`)).toBe('ask');
  });
});

bunTest.describe('git state after a harmless redirect', () => {
  bunTest.test('keeps the branch check after 2>&1 and /dev/null', () => {
    const { dir } = makeRepo();

    for (const command of [
      'git fetch -q origin shared 2>&1 | tail -1; git branch -f backup/new HEAD',
      'git log -1 2>/dev/null; git branch -f backup/new HEAD',
      'git log -1 > /dev/null; git branch -f backup/new HEAD',
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'allow']);
    }

    for (const command of [
      'git log -1 > out.txt; git branch -f backup/new HEAD',
      'git log -1 >&2 ; git branch -f shared HEAD',
      'git log -1 2> err.txt; git branch -f shared HEAD',
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'ask']);
    }
  });
});

bunTest.describe('git fetch of a remote-tracking ref', () => {
  bunTest.test('allows a forced refspec whose destination is a remote-tracking ref', () => {
    const { dir } = makeRepo();

    for (const command of [
      'git fetch --quiet --no-tags origin +refs/heads/main:refs/remotes/origin/main',
      'git fetch origin +refs/heads/*:refs/remotes/origin/*',
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'allow']);
    }
  });

  bunTest.test(
    'keeps a forced refspec for a branch, a path escape or a second force denied',
    () => {
      const { dir } = makeRepo();

      for (const command of [
        'git fetch origin +refs/heads/main:refs/heads/main',
        'git fetch origin +refs/heads/main:refs/remotes/../heads/main',
        'git fetch origin refs/heads/main:+refs/remotes/origin/main',
        'git fetch origin +refs/heads/main:refs/remotes/origin/main +refs/heads/x:refs/heads/x',
        'git fetch origin +refs/heads/main',
      ]) {
        bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'deny']);
      }
    },
  );
});

bunTest.describe('git -c credential.interactive', () => {
  bunTest.test('allows turning prompts off and keeps other credential keys denied', () => {
    const { dir } = makeRepo();

    bunTest
      .expect(kindIn(dir, 'git -c credential.interactive=never fetch --quiet origin shared'))
      .toBe('allow');

    for (const command of [
      'git -c credential.interactive=always fetch origin shared',
      'git -c credential.helper=/tmp/x fetch origin shared',
      'git -c credential.helper=!sh fetch origin shared',
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'deny']);
    }
  });
});

bunTest.describe('git tracing variables', () => {
  bunTest.test('allows the off and on values of GIT_TRACE and GIT_CURL_VERBOSE', () => {
    const { dir } = makeRepo();

    for (const command of [
      'GIT_TRACE=0 GIT_CURL_VERBOSE=0 git status',
      'GIT_CURL_VERBOSE=1 git status',
      'GIT_TRACE=1 git status',
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'allow']);
    }

    for (const command of [
      'GIT_CURL_VERBOSE=/tmp/x git status',
      'GIT_TRACE=/tmp/x git status',
      'GIT_TRACE_PERFORMANCE=/tmp/x git status',
    ]) {
      bunTest.expect([command, kindIn(dir, command)]).toEqual([command, 'deny']);
    }
  });
});
