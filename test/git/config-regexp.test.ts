import * as bunTest from 'bun:test';

import { analyzeBash } from '../../src/lib/bash';
import { bashGit } from '../../src/rules/bash-git';

const gitDecision = (command: string) =>
  bashGit(analyzeBash(command, { cwd: '/work/example.git.feature' }), {
    protectedBranches: ['main'],
  });

bunTest.describe('git config --get-regexp', () => {
  bunTest.test('allows an anchored literal pattern under a harmless section', () => {
    for (const command of [
      'git config --get-regexp ^core',
      String.raw`git config --get-regexp "^core\."`,
      'git config --get-regexp "^core.*"',
      'git config --local --get-regexp ^user.name',
      'git config --get-regexp ^user.email',
      'git config --get-regexp ^remote.origin.fetch',
      String.raw`git config --get-regexp ^branch\.main\.`,
      'git config --get-regexp ^fetch',
      'git config --get-regexp ^pull',
      'git config --get-regexp ^push',
      'git config --get-regexp ^merge',
      'git config --get-regexp ^rebase',
      'git config --get-regexp ^gc',
      'git config --get-regexp ^maintenance',
      'git config --get-regexp ^commitgraph',
      'git config --get-regexp ^diff',
      'git config --get-regexp ^color',
      'git config --get-regexp ^advice',
      'git config --get-regexp ^init',
      'git config --get-regexp ^status',
      'git config --get-regexp ^log',
      'git config --get-regexp ^rerere',
    ]) {
      bunTest.expect(gitDecision(command).kind, command).toBe('allow');
    }
  });

  bunTest.test('keeps listings, unanchored, and credential-reaching patterns denied', () => {
    for (const command of [
      'git config --list',
      'git config -l',
      'git config --show-origin --list',
      'git config --get-urlmatch http https://example.com',
      'git config --get-regexp core',
      'git config --get-regexp "core.*"',
      'git config --get-regexp alias',
      'git config --get-regexp ".*"',
      'git config --get-regexp "^.*core"',
      'git config --get-regexp "^core|credential"',
      'git config --get-regexp "^(core|credential)"',
      'git config --get-regexp "^credential"',
      'git config --get-regexp "^url"',
      'git config --get-regexp "^core.*token"',
      'git config --get-regexp "^core.*key"',
      'git config --get-regexp "^core.*auth"',
      'git config --get-regexp "^http"',
      'git config --get-regexp "^remote.origin.url"',
      'git config --get-regexp "^c.*"',
      'git config --get-regexp "^[c]ore"',
      'git config --get-regexp ^core --show-origin',
      'git config --get-regexp ^core --file /tmp/x',
      'git config --get-regexp ^core ^credential',
      'git config --get-regexp',
    ]) {
      bunTest.expect(gitDecision(command).kind, command).toBe('deny');
    }
  });
});
