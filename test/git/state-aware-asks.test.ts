import * as bunTest from 'bun:test';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

import { commit, decideGit, makeRepo, runGit } from '../support/git-fixture';

// Each test builds a real repository. `main` and `shared` are pushed, and `topic` is checked out
// with one unpushed commit on top of `shared`. Tracked files: alpha, beta, shared, gamma.

const write = (dir: string, name: string, text: string): void => {
  mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
  writeFileSync(path.join(dir, name), text);
};

// A linked worktree on its own unpushed branch, level with `topic`.
const addLinkedWorktree = (dir: string, top: string): string => {
  const linked = path.join(top, 'linked');
  runGit(dir, 'worktree', 'add', '-b', 'linked-topic', linked, 'topic');

  return linked;
};

// A patch of one file's edit, saved after the file is restored.
const makePatch = (dir: string, top: string, file: string, text: string): string => {
  const patch = path.join(top, `${file}.patch`);
  write(dir, file, text);
  writeFileSync(patch, `${runGit(dir, 'diff', '--', file)}\n`);
  runGit(dir, 'checkout', '--', file);

  return patch;
};

bunTest.describe('git apply of a patch that reverses cleanly', () => {
  bunTest.test('allows a reverse of a saved patch file', () => {
    const { dir, top } = makeRepo();
    const patch = path.join(top, 'gamma.patch');
    writeFileSync(patch, `${runGit(dir, 'show', 'HEAD')}\n`);
    bunTest.expect(decideGit(`git apply -R ${patch}`, dir).kind).toBe('allow');
    bunTest.expect(decideGit(`git apply --reverse ${patch}`, dir).kind).toBe('allow');
  });

  bunTest.test('allows a reverse of a patch piped from git show or git diff', () => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit('git show HEAD | git apply -R', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git show HEAD | git apply --reverse', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git show HEAD -- gamma.txt | git apply -R', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git diff shared HEAD | git apply -R', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git show HEAD | git -C . apply -R', dir).kind).toBe('allow');
  });

  bunTest.test('allows the reverse even when other files have uncommitted edits', () => {
    const { dir } = makeRepo();
    write(dir, 'alpha.txt', 'alpha one\nlocal edit\n');
    bunTest.expect(decideGit('git show HEAD | git apply -R', dir).kind).toBe('allow');
  });

  bunTest.test('asks when the patch no longer reverses cleanly', () => {
    const { dir } = makeRepo();
    write(dir, 'gamma.txt', 'gamma one\nlater edit\n');
    commit(dir, 'gamma.txt', 'gamma changed\n');
    bunTest
      .expect(decideGit('git show HEAD~1 | git apply -R', dir))
      .toMatchObject({ kind: 'ask', rule: 'git-apply' });
  });

  bunTest.test('asks when the reverse conflicts with an uncommitted edit', () => {
    const { dir, top } = makeRepo();
    const patch = path.join(top, 'gamma.patch');
    writeFileSync(patch, `${runGit(dir, 'show', 'HEAD')}\n`);
    write(dir, 'gamma.txt', 'gamma edited by hand\n');
    bunTest
      .expect(decideGit(`git apply -R ${patch}`, dir))
      .toMatchObject({ kind: 'ask', rule: 'git-apply-dirty-tree' });
    bunTest
      .expect(decideGit('git show HEAD | git apply -R', dir))
      .toMatchObject({ kind: 'ask', rule: 'git-apply' });
  });

  bunTest.test('asks for input that is not a git show or git diff pipe', () => {
    const { dir, top } = makeRepo();
    const patch = path.join(top, 'gamma.patch');
    writeFileSync(patch, `${runGit(dir, 'show', 'HEAD')}\n`);

    for (const command of [
      `cat ${patch} | git apply -R`,
      'git apply -R',
      'git log -p -1 | git apply -R',
      'git show --output=out.patch HEAD | git apply -R',
      'git show --ext-diff HEAD | git apply -R',
      'git -c diff.external=./run.sh show HEAD | git apply -R',
      'git show HEAD:gamma.txt | git apply -R',
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).not.toBe('allow');
    }
  });

  bunTest.test('keeps asking for unsafe path options and conflict markers', () => {
    const { dir } = makeRepo();
    write(dir, 'alpha.txt', 'alpha one\nlocal edit\n');

    for (const command of [
      'git show HEAD | git apply -R --unsafe-paths',
      'git show HEAD | git apply -R --directory=/etc',
      'git show HEAD | git apply -R --3way',
      'git show HEAD | git apply -R --reject',
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).toBe('ask');
    }
  });
});

bunTest.describe('git apply --index of a checked patch', () => {
  bunTest.test('allows it on a dirty tree when the files it changes are unchanged', () => {
    const { dir, top } = makeRepo();
    const patch = makePatch(dir, top, 'beta.txt', 'beta two\n');
    write(dir, 'alpha.txt', 'alpha one\nlocal edit\n');
    bunTest.expect(decideGit(`git apply --index ${patch}`, dir).kind).toBe('allow');
  });

  bunTest.test('asks when a file the patch changes has an uncommitted edit', () => {
    const { dir, top } = makeRepo();
    const patch = makePatch(dir, top, 'beta.txt', 'beta two\n');
    write(dir, 'alpha.txt', 'alpha one\nlocal edit\n');
    bunTest.expect(decideGit(`git apply --index ${patch}`, dir).kind).toBe('allow');
    write(dir, 'beta.txt', 'beta one\nlocal line\n');
    bunTest
      .expect(decideGit(`git apply --index ${patch}`, dir))
      .toMatchObject({ kind: 'ask', rule: 'git-apply-dirty-tree' });
  });

  bunTest.test('reads both paths of a rename', () => {
    const { dir, top } = makeRepo();
    const patch = path.join(top, 'rename.patch');
    runGit(dir, 'mv', 'beta.txt', 'beta-renamed.txt');
    writeFileSync(patch, `${runGit(dir, 'diff', '--cached', '-M', 'HEAD')}\n`);
    runGit(dir, 'mv', 'beta-renamed.txt', 'beta.txt');
    write(dir, 'alpha.txt', 'alpha one\nlocal edit\n');
    bunTest.expect(decideGit(`git apply --index ${patch}`, dir).kind).toBe('allow');
    write(dir, 'beta.txt', 'beta one\nlocal line\n');
    bunTest.expect(decideGit(`git apply --index ${patch}`, dir).kind).toBe('ask');
  });

  bunTest.test('asks when the patch does not apply', () => {
    const { dir, top } = makeRepo();
    const patch = makePatch(dir, top, 'beta.txt', 'beta two\n');
    commit(dir, 'beta.txt', 'beta moved on\n');
    write(dir, 'alpha.txt', 'alpha one\nlocal edit\n');
    bunTest
      .expect(decideGit(`git apply --index ${patch}`, dir))
      .toMatchObject({ kind: 'ask', rule: 'git-apply-dirty-tree' });
  });
});

bunTest.describe('git rm of recoverable paths', () => {
  bunTest.test('allows tracked paths that match HEAD', () => {
    const { dir } = makeRepo();
    write(dir, 'docs/guide.md', 'guide\n');
    runGit(dir, 'add', 'docs/guide.md');
    runGit(dir, 'commit', '-m', 'docs: add guide');

    for (const command of [
      'git rm beta.txt',
      'git rm -- beta.txt gamma.txt',
      'git rm -q beta.txt',
      'git rm -r docs',
      'git rm --cached beta.txt',
      'git -C . rm alpha.txt',
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).toBe('allow');
    }
  });

  bunTest.test('asks when a path is modified, staged, or forced', () => {
    const { dir } = makeRepo();
    write(dir, 'docs/guide.md', 'guide\n');
    runGit(dir, 'add', 'docs/guide.md');
    runGit(dir, 'commit', '-m', 'docs: add guide');
    write(dir, 'alpha.txt', 'alpha one\nlocal edit\n');
    write(dir, 'docs/guide.md', 'guide\nlocal edit\n');
    write(dir, 'fresh.txt', 'new\n');
    runGit(dir, 'add', 'fresh.txt');

    for (const command of [
      'git rm alpha.txt',
      'git rm -r docs',
      'git rm fresh.txt',
      'git rm -f beta.txt',
      'git rm -rf beta.txt',
      'git rm --force beta.txt',
    ]) {
      bunTest
        .expect(decideGit(command, dir), command)
        .toMatchObject({ kind: 'ask', rule: 'git-rm' });
    }
  });

  bunTest.test('asks for untracked, glob, and whole-tree paths', () => {
    const { dir } = makeRepo();
    write(dir, 'scratch.txt', 'untracked\n');

    for (const command of [
      'git rm scratch.txt',
      "git rm '*.txt'",
      'git rm -r .',
      'git rm -r ..',
      "git rm ':/'",
      'git rm',
    ]) {
      bunTest
        .expect(decideGit(command, dir), command)
        .toMatchObject({ kind: 'ask', rule: 'git-rm' });
    }
  });

  bunTest.test('keeps denying computed paths', () => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit('git rm $(cat list.txt)', dir).kind).toBe('deny');
  });
});

bunTest.describe('git reset with a pathspec', () => {
  bunTest.test('allows unstaging paths', () => {
    const { dir } = makeRepo();
    write(dir, 'alpha.txt', 'alpha one\nlocal edit\n');
    runGit(dir, 'add', 'alpha.txt');

    for (const command of [
      'git reset -- alpha.txt',
      'git reset alpha.txt',
      'git reset HEAD alpha.txt',
      'git reset HEAD -- alpha.txt beta.txt',
      'git reset -q -- alpha.txt',
      'git reset --mixed -- alpha.txt',
      'git reset HEAD~1 -- alpha.txt',
      'git reset -- .',
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).toBe('allow');
    }
  });

  bunTest.test('still asks or denies when HEAD would move or the tree would change', () => {
    const { dir } = makeRepo();
    write(dir, 'alpha.txt', 'alpha one\nlocal edit\n');

    for (const [command, kind] of [
      ['git reset HEAD~1', 'ask'],
      ['git reset --mixed HEAD~1', 'ask'],
      ['git reset --soft HEAD~1', 'ask'],
      ['git reset --keep HEAD~1', 'ask'],
      ['git reset -p alpha.txt', 'ask'],
      ['git reset alpha.txt missing.txt', 'ask'],
      ['git reset HEAD --', 'ask'],
      ['git reset --hard', 'deny'],
      ['git reset --hard -- alpha.txt', 'deny'],
      ['git reset --hard HEAD~1', 'deny'],
    ] as const) {
      bunTest.expect(decideGit(command, dir).kind, command).toBe(kind);
    }
  });
});

bunTest.describe('git rebase of unpushed commits', () => {
  bunTest.test('allows a rebase of a branch that was never pushed', () => {
    const { dir } = makeRepo();
    runGit(dir, 'checkout', 'main');
    runGit(dir, 'checkout', '-b', 'feature');
    commit(dir, 'delta.txt', 'delta\n');

    for (const command of [
      'git rebase main',
      'git rebase origin/main',
      'git rebase --onto main main',
      'git rebase -q --no-verify main',
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).toBe('allow');
    }
  });

  bunTest.test('allows a rebase when only unpushed commits are rewritten', () => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit('git rebase shared', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git -C . rebase shared', dir).kind).toBe('allow');
  });

  bunTest.test('asks when the rebase would rewrite a pushed commit', () => {
    const { dir } = makeRepo();
    bunTest
      .expect(decideGit('git rebase main', dir))
      .toMatchObject({ kind: 'ask', rule: 'git-rebase-onto-protected' });
    runGit(dir, 'push', 'origin', 'topic');
    bunTest.expect(decideGit('git rebase shared', dir).kind).toBe('ask');
  });

  bunTest.test('asks when the configured upstream has no tracking ref', () => {
    const { dir } = makeRepo();
    runGit(dir, 'config', 'branch.topic.remote', 'origin');
    runGit(dir, 'config', 'branch.topic.merge', 'refs/heads/topic');
    bunTest.expect(decideGit('git rebase shared', dir).kind).toBe('ask');
  });

  bunTest.test('never rebases a protected branch', () => {
    const { dir } = makeRepo();
    runGit(dir, 'checkout', 'main');
    commit(dir, 'delta.txt', 'delta\n');
    bunTest.expect(decideGit('git rebase origin/shared', dir).kind).toBe('ask');
  });

  bunTest.test(
    'keeps asking for a branch argument, scripts, strategies, and interactive use',
    () => {
      const { dir } = makeRepo();

      for (const [command, kind] of [
        ['git rebase shared topic', 'ask'],
        ['git rebase --exec ./check.sh shared', 'ask'],
        ['git rebase --strategy-option ours shared', 'ask'],
        ['git rebase -s custom shared', 'ask'],
        ['git rebase --autostash shared', 'ask'],
        ['git rebase --root', 'ask'],
        ['git rebase --update-refs shared', 'ask'],
        ['git rebase -i shared', 'deny'],
      ] as const) {
        bunTest.expect(decideGit(command, dir).kind, command).toBe(kind);
      }
    },
  );

  bunTest.test('does not trust a state probed before a push in the same command', () => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit('git push origin topic && git rebase shared', dir).kind).toBe('ask');
  });
});

bunTest.describe('discarding explicit files in a linked worktree', () => {
  bunTest.test('allows literal tracked files with uncommitted changes', () => {
    const { dir, top } = makeRepo();
    const linked = addLinkedWorktree(dir, top);
    write(linked, 'alpha.txt', 'alpha one\nlocal edit\n');
    write(linked, 'docs/guide.md', 'guide\n');
    runGit(linked, 'add', 'docs/guide.md');
    runGit(linked, 'commit', '-m', 'docs: add guide');
    write(linked, 'docs/guide.md', 'guide\nlocal edit\n');

    for (const command of [
      'git checkout -- alpha.txt',
      'git checkout -q -- alpha.txt beta.txt',
      'git checkout HEAD -- alpha.txt',
      'git checkout alpha.txt',
      'git checkout -- docs/guide.md',
      'git restore alpha.txt',
      'git restore -- alpha.txt docs/guide.md',
      'git restore --worktree -- alpha.txt',
      'git restore --staged --worktree -- alpha.txt',
      'git restore --source=HEAD~1 -- alpha.txt',
      'git restore --source=shared --worktree -- alpha.txt',
    ]) {
      bunTest.expect(decideGit(command, linked).kind, command).toBe('allow');
    }

    bunTest.expect(decideGit('git -C linked checkout -- alpha.txt', top).kind).toBe('allow');
  });

  bunTest.test('keeps blocking whole-tree, directory, glob, and untracked targets', () => {
    const { dir, top } = makeRepo();
    const linked = addLinkedWorktree(dir, top);
    write(linked, 'alpha.txt', 'alpha one\nlocal edit\n');
    write(linked, 'docs/guide.md', 'guide\n');
    runGit(linked, 'add', 'docs/guide.md');
    runGit(linked, 'commit', '-m', 'docs: add guide');
    write(linked, 'docs/guide.md', 'guide\nlocal edit\n');
    write(linked, 'scratch.txt', 'untracked\n');

    for (const command of [
      'git checkout -- .',
      'git checkout .',
      "git checkout -- ':/'",
      'git checkout -- docs',
      "git checkout -- '*.txt'",
      'git checkout -f',
      'git checkout -f -- alpha.txt',
      'git checkout -- ../alpha.txt',
      'git restore .',
      'git restore -- .',
      "git restore ':/'",
      'git restore docs',
      "git restore '*.txt'",
      'git restore --source=HEAD~1 .',
      'git restore --worktree .',
      'git restore --pathspec-from-file=paths.txt',
      'git restore -p alpha.txt',
      'git restore --source=nowhere -- alpha.txt',
    ]) {
      bunTest.expect(decideGit(command, linked).kind, command).toBe('deny');
    }
  });

  bunTest.test('keeps the main checkout behaviour', () => {
    const { dir } = makeRepo();
    write(dir, 'alpha.txt', 'alpha one\nlocal edit\n');

    for (const command of [
      'git checkout -- alpha.txt',
      'git checkout alpha.txt',
      'git restore alpha.txt',
      'git restore --source=HEAD~1 -- alpha.txt',
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).toBe('deny');
    }

    bunTest.expect(decideGit('git checkout -- beta.txt', dir).kind).toBe('allow');
  });

  bunTest.test('does not trust a state probed before another command in the same command', () => {
    const { dir, top } = makeRepo();
    const linked = addLinkedWorktree(dir, top);
    write(linked, 'alpha.txt', 'alpha one\nlocal edit\n');
    bunTest
      .expect(decideGit('git add alpha.txt && git checkout -- alpha.txt', linked).kind)
      .toBe('deny');
  });
});

bunTest.describe('amend behind wrappers', () => {
  bunTest.test('allows an unpushed commit behind nice, env prefixes, and -C', () => {
    const { dir, top } = makeRepo();
    const message = path.join(top, 'message.txt');
    writeFileSync(message, 'fix: reword\n');

    for (const command of [
      'GIT_EDITOR=true git commit -q --amend --no-edit',
      `nice -n 19 git commit --amend -F ${message}`,
      `nice -n 19 git -C ${dir} commit --amend -F ${message}`,
      `GIT_EDITOR=true nice -n 19 git -C ${dir} commit -q --amend --no-edit`,
      'ionice -c 3 git commit --amend --no-edit',
      'time git commit --amend --no-edit',
      'env GIT_EDITOR=true git commit --amend --no-edit',
      'git add alpha.txt && GIT_EDITOR=true git commit -q --amend --no-edit',
      `git add alpha.txt && nice -n 19 git commit --amend -F ${message}`,
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).toBe('allow');
    }
  });

  bunTest.test('allows an unpushed commit in a linked worktree', () => {
    const { dir, top } = makeRepo();
    const linked = addLinkedWorktree(dir, top);
    bunTest.expect(decideGit('nice -n 19 git commit --amend --no-edit', linked).kind).toBe('allow');
  });

  bunTest.test('still denies a pushed commit behind every wrapper', () => {
    const { dir, top } = makeRepo();
    const message = path.join(top, 'message.txt');
    writeFileSync(message, 'fix: reword\n');
    runGit(dir, 'push', 'origin', 'topic');

    for (const command of [
      'GIT_EDITOR=true git commit -q --amend --no-edit',
      `nice -n 19 git commit --amend -F ${message}`,
      `nice -n 19 git -C ${dir} commit --amend -F ${message}`,
      'git add alpha.txt && GIT_EDITOR=true git commit --amend --no-edit',
    ]) {
      bunTest
        .expect(decideGit(command, dir), command)
        .toMatchObject({ kind: 'deny', rule: 'git-commit-amend' });
    }
  });

  bunTest.test('still denies when an earlier command could move HEAD or a remote ref', () => {
    const { dir } = makeRepo();

    for (const command of [
      'git push origin topic && nice -n 19 git commit --amend --no-edit',
      'git checkout shared && git commit --amend --no-edit',
      'git fetch --prune && git commit --amend --no-edit',
      'git commit -m "fix: more" && git commit --amend --no-edit',
      'nice -n 19 git push origin topic; git commit --amend --no-edit',
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).toBe('deny');
    }
  });

  bunTest.test('still denies a protected branch and an environment that names a program', () => {
    const { dir } = makeRepo();
    runGit(dir, 'checkout', 'main');
    commit(dir, 'delta.txt', 'delta\n');
    bunTest.expect(decideGit('nice -n 19 git commit --amend --no-edit', dir).kind).toBe('deny');
    runGit(dir, 'checkout', 'topic');
    bunTest
      .expect(decideGit('PATH=/tmp/shadow git commit --amend --no-edit', dir).kind)
      .toBe('deny');
    bunTest.expect(decideGit('GIT_DIR=.git git commit --amend --no-edit', dir).kind).toBe('deny');
  });
});

bunTest.describe('commit messages that Git writes', () => {
  bunTest.test('exempts merge, revert, fixup, and squash subjects', () => {
    const { dir } = makeRepo();

    for (const message of [
      "Merge branch 'feature' into topic",
      'Merge remote-tracking branch origin/main',
      'Merge pull request 12 from example/feature',
      'Revert "feat: add parser"',
      'fixup! feat: add parser',
      'squash! fix(parser): handle empty input',
    ]) {
      bunTest.expect(decideGit(`git commit -m '${message}'`, dir).kind, message).toBe('allow');
    }
  });

  bunTest.test('allows --no-edit and a message file with a merge subject', () => {
    const { dir, top } = makeRepo();
    const message = path.join(top, 'merge.txt');
    writeFileSync(message, "Merge branch 'feature' into topic\n");
    bunTest.expect(decideGit('git commit --no-edit', dir).kind).toBe('allow');
    bunTest.expect(decideGit(`git commit -F ${message}`, dir).kind).toBe('allow');
    bunTest.expect(decideGit(`git commit --file=${message}`, dir).kind).toBe('allow');
  });

  bunTest.test('still denies hand-written messages that break the convention', () => {
    const { dir } = makeRepo();

    for (const message of [
      'update things',
      'Merged feature',
      'Merge',
      'merge branch x',
      'Reverted the parser',
      'Revert the parser',
      'fixup feat: x',
      'wip: Merge branch',
      'feature: add parser',
    ]) {
      bunTest
        .expect(decideGit(`git commit -m '${message}'`, dir), message)
        .toMatchObject({ kind: 'deny', rule: 'git-commit-non-conventional' });
    }
  });

  bunTest.test('keeps the editor and no-message guards for merge subjects', () => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit('git commit', dir).rule).toBe('git-commit-no-message');
    bunTest
      .expect(decideGit("GIT_EDITOR=vim git commit -m 'Merge branch x'", dir).rule)
      .toBe('git-editor-override');
  });
});

bunTest.describe('computed arguments to object and ref commands', () => {
  bunTest.test('allows commit-tree with computed arguments', () => {
    const { dir } = makeRepo();

    for (const command of [
      'git commit-tree -p HEAD -m "chore: rebuild" "$(git write-tree)"',
      'git commit-tree HEAD^{tree} -p $(git rev-parse HEAD) -m "chore: rebuild"',
      'T=$(git rev-parse HEAD^{tree}); git commit-tree "$T" -p HEAD -m "chore: rebuild"',
      'git commit-tree -p "$PARENT" -m "chore: rebuild" HEAD^{tree}',
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).toBe('allow');
    }
  });

  bunTest.test(
    'allows update-ref and branch values computed by git rev-parse or commit-tree',
    () => {
      const { dir } = makeRepo();

      for (const command of [
        'git update-ref refs/heads/rescue "$(git rev-parse HEAD)"',
        'git update-ref refs/heads/rescue $(git rev-parse HEAD~1)',
        'git update-ref -m "chore: move" refs/heads/rescue "$(git rev-parse HEAD)" "$(git rev-parse shared)"',
        'SHA=$(git rev-parse HEAD); git update-ref refs/heads/rescue "$SHA"',
        'T=$(git commit-tree HEAD^{tree} -p HEAD -m "chore: copy"); git update-ref refs/heads/rescue "$T"',
        'T=$(git commit-tree HEAD^{tree} -p HEAD -m "chore: copy") && git update-ref refs/heads/topic "$T"',
        'git update-ref refs/heads/rescue HEAD',
        'git branch rescue "$(git rev-parse HEAD)"',
        'SHA=$(git rev-parse HEAD~1); git branch rescue "$SHA"',
        'SHA=$(git rev-parse HEAD~1); git branch -f rescue "$SHA"',
      ]) {
        bunTest.expect(decideGit(command, dir).kind, command).toBe('allow');
      }
    },
  );

  bunTest.test('keeps denying protected, remote, tag, and computed ref names', () => {
    const { dir } = makeRepo();

    for (const command of [
      'git update-ref refs/heads/main "$(git rev-parse HEAD)"',
      'git update-ref refs/heads/Main "$(git rev-parse HEAD)"',
      'git update-ref refs/heads/MAIN HEAD',
      'git update-ref refs/remotes/origin/topic "$(git rev-parse HEAD)"',
      'git update-ref refs/tags/v1 "$(git rev-parse HEAD)"',
      'git update-ref HEAD "$(git rev-parse shared)"',
      'git update-ref -d refs/heads/rescue',
      'git update-ref --stdin',
      'git update-ref refs/heads/rescue',
      'git update-ref "refs/heads/$(git rev-parse --abbrev-ref HEAD)" HEAD',
      'B=$(git rev-parse --abbrev-ref HEAD); git update-ref "refs/heads/$B" HEAD',
      'git update-ref "$(git rev-parse --symbolic-full-name HEAD)" HEAD~1',
      'git update-ref refs/heads/rescue "$(cat target.txt)"',
      'git update-ref refs/heads/rescue "$(git rev-parse HEAD; rm -rf .)"',
      'git update-ref refs/heads/rescue "$(git rev-parse $(cat x))"',
      'git branch -f "$(git rev-parse --abbrev-ref HEAD)" HEAD~1',
      'B=$(git rev-parse --abbrev-ref HEAD); git branch -D "$B"',
      'B=$(git rev-parse --abbrev-ref HEAD); git branch -f $B shared',
      'git branch -D "$(git rev-parse HEAD)"',
      'git branch -m rescue "$(git rev-parse HEAD)"',
      'git branch --set-upstream-to="$(git rev-parse HEAD)"',
      'git branch rescue "$(echo main)"',
      'git branch rescue "$(cat target.txt)"',
    ]) {
      const decision = decideGit(command, dir);
      bunTest.expect(['deny', 'ask'], command).toContain(decision.kind);
    }
  });

  bunTest.test('keeps the exact verdicts for protected branches and dynamic names', () => {
    const { dir } = makeRepo();
    bunTest
      .expect(decideGit('git update-ref refs/heads/main "$(git rev-parse HEAD)"', dir))
      .toMatchObject({ kind: 'deny', rule: 'git-update-ref' });
    bunTest
      .expect(decideGit('B=$(git rev-parse --abbrev-ref HEAD); git branch -D "$B"', dir))
      .toMatchObject({ kind: 'deny', rule: 'git-dynamic-mutation' });
    bunTest
      .expect(decideGit('git update-ref "refs/heads/$(cat name.txt)" HEAD', dir))
      .toMatchObject({ kind: 'deny', rule: 'git-dynamic-mutation' });
    bunTest
      .expect(decideGit('git update-ref -d refs/heads/rescue', dir))
      .toMatchObject({ kind: 'deny', rule: 'git-update-ref' });
  });

  bunTest.test('keeps denying other computed git mutations', () => {
    const { dir } = makeRepo();

    for (const command of [
      'git reset --hard "$(git rev-parse HEAD~1)"',
      'git push origin "$(git rev-parse --abbrev-ref HEAD)"',
      'git tag -d "$(git rev-parse HEAD)"',
      'git checkout "$(git rev-parse HEAD~1)" -- alpha.txt',
      'git clean -fd "$(git rev-parse HEAD)"',
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).toBe('deny');
    }
  });
});
