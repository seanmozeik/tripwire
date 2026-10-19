import * as bunTest from 'bun:test';

import { analyzeBash } from '../../src/lib/bash';
import { bashGit } from '../../src/rules/bash-git';

const gitDecision = (command: string) =>
  bashGit(analyzeBash(command, { cwd: '/work/example.git.feature' }), {
    protectedBranches: ['main', 'release'],
  });

// Split so the braced expansion is not read as a template placeholder.
const BRACED_PATH = ['export PATH=/opt/tools/bin:$', '{PATH}; git commit -q -m "x"'].join('');

const TOOLS = 'export PATH=$TOOLS/node_modules/.bin:$PATH';

bunTest.describe('PATH and HOME overrides on Git commands', () => {
  bunTest.test('allows a tool directory on PATH before ordinary Git work', () => {
    for (const command of [
      `${TOOLS}; cd $WORK && git diff -U0 HEAD -- file`,
      `${TOOLS}; cd $WORK && git commit -q -m "fix(x): y" && with-package-pnpm.sh $WORK -- git push -u origin branch`,
      `${TOOLS}; git commit -q -m "fix(x): y"`,
      'export PATH="$TOOLS/node_modules/.bin:$PATH"; git push origin branch',
      BRACED_PATH,
      'export PATH=$HOME/.bun/bin:$PATH; git fetch origin',
    ]) {
      bunTest.expect(gitDecision(command).kind, command).toBe('allow');
    }
  });

  bunTest.test('does not report HOME when branches only joined its default binding', () => {
    for (const command of [
      'git commit -m x && while read l; do echo $l; done < f; git push origin branch',
      'if a; then for i in 1; do export X=1; done; fi; git push origin branch',
    ]) {
      bunTest.expect(gitDecision(command).kind, command).toBe('allow');
    }
  });

  bunTest.test('ignores PATH and HOME on plain read-only Git commands', () => {
    for (const command of [
      'PATH=/tmp/evil:$PATH git status',
      'HOME=/tmp/x git diff HEAD',
      'export HOME=/tmp/x; git log --oneline',
      'env HOME=/tmp/x PATH=/tmp/evil git show HEAD',
      'HOME=/tmp/x git ls-files',
      'PATH=/tmp/evil git rev-parse HEAD',
      'HOME=/tmp/x git blame file',
      'HOME=/tmp/x git grep needle',
      'HOME=/tmp/x git ls-tree HEAD',
      'HOME=/tmp/x git cat-file -p HEAD',
      'HOME=/tmp/x git for-each-ref',
      'HOME=/tmp/x git merge-base a b',
      'HOME=/tmp/x git branch --list',
      'HOME=/tmp/x git remote -v',
      'HOME=/tmp/x git config --get user.name',
    ]) {
      bunTest.expect(gitDecision(command).kind, command).toBe('allow');
    }
  });

  bunTest.test(
    'keeps denying inline and non-tool PATH or HOME on process-starting commands',
    () => {
      for (const command of [
        'PATH=/tmp/evil:$PATH git commit -m x',
        'PATH=$TOOLS/bin:$PATH git push origin branch',
        'HOME=/tmp/x git commit -m x',
        'HOME=/tmp/x git push origin branch',
        'env HOME=/tmp/x git fetch origin',
        'env PATH=/tmp/evil:$PATH git pull',
        'export PATH=/tmp/evil:$PATH; git commit -m x',
        'export PATH=/tmp/evil; git push origin branch',
        'export PATH=$TOOLS:$PATH; git merge topic',
        'export HOME=/tmp/x; git commit -m x',
        'export HOME=$TOOLS/node_modules/.bin:$PATH; git tag v1',
        'export PATH=$TOOLS/node_modules/.bin:$PATH:/tmp/evil; git rebase main',
        'export PATH=/tmp/evil/lib:$PATH; git clone https://example.com/a.git',
        'HOME=/tmp/x git branch -m old new',
        'HOME=/tmp/x git remote add origin https://example.com/a.git',
        'HOME=/tmp/x git stash',
        'HOME=/tmp/x git config --global user.name x',
      ]) {
        bunTest.expect(gitDecision(command).rule, command).toBe('git-program-setting');
      }
    },
  );

  bunTest.test('keeps denying program-naming Git settings on read-only commands', () => {
    for (const command of [
      'GIT_SSH_COMMAND=/tmp/x git status',
      'GIT_EXTERNAL_DIFF=/tmp/x git diff',
      'GIT_PAGER=/tmp/x git log',
      'git -c core.sshCommand=/tmp/x status',
      'git -c core.fsmonitor=/tmp/x status',
      'git -c core.pager=/tmp/x log',
    ]) {
      bunTest.expect(gitDecision(command).rule, command).toBe('git-program-setting');
    }
  });

  bunTest.test('state-aware allows still reject a PATH or HOME override', () => {
    for (const command of [
      `${TOOLS}; git reset --hard HEAD`,
      `${TOOLS}; git checkout -- file`,
      'HOME=/tmp/x git restore file',
      `${TOOLS}; git branch -D topic`,
    ]) {
      bunTest.expect(gitDecision(command).kind, command).not.toBe('allow');
    }
  });
});
