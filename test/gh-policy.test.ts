import * as bunTest from 'bun:test';
import { readFileSync } from 'node:fs';

import { decideBash } from '../src/dispatch';
import { GH_CORE_COMMANDS } from '../src/lib/bash/gh-policy';

const kind = (command: string): string =>
  decideBash(command, {}, { cwd: '/tripwire-policy-fixture' }).kind;

const installedCommands = (): string[] => {
  const help = readFileSync(new URL('fixtures/gh-help.txt', import.meta.url), 'utf8');
  const out: string[] = [];
  let inCommands = false;

  for (const line of help.split('\n')) {
    if (/^[A-Z][A-Z ]*$/u.test(line)) {
      inCommands = line.endsWith('COMMANDS');
    } else if (inCommands) {
      const match = /^ {2}(?<name>[a-z-]+):/u.exec(line);

      if (match?.groups?.['name'] !== undefined) {
        out.push(match.groups['name']);
      }
    }
  }

  return out;
};

bunTest.test('core command list matches the saved `gh --help` output', () => {
  const listed = installedCommands();

  bunTest.expect(listed.length).toBeGreaterThan(20);
  bunTest.expect([...new Set(listed)].filter((name) => !GH_CORE_COMMANDS.has(name))).toEqual([]);
  bunTest
    .expect([...GH_CORE_COMMANDS].filter((name) => name !== 'help' && !listed.includes(name)))
    .toEqual([]);
});

bunTest.test.each([
  'gh pr view 1',
  'gh pr list --state open',
  'gh pr status',
  'gh pr checks 1',
  'gh pr diff 1',
  'gh pr update-branch 1',
  'gh pr update-branch 1 --rebase',
  'gh issue view 1',
  'gh issue list',
  'gh issue status',
  'gh repo view example/project',
  'gh repo list example',
  'gh repo clone example/project',
  'gh repo deploy-key list',
  'gh repo autolink list',
  'gh release view v1',
  'gh release list',
  'gh release download v1',
  'gh workflow view ci.yml',
  'gh workflow list',
  'gh run view 1 --log',
  'gh run list --workflow ci.yml',
  'gh run list -w ci.yml',
  'gh run watch 1',
  'gh cache list',
  'gh label list',
  'gh gist view abc',
  'gh gist list',
  'gh secret list',
  'gh variable list',
  'gh variable get NAME',
  'gh ssh-key list',
  'gh gpg-key list',
  'gh auth status',
  'gh codespace list',
  'gh project view 1 --owner example',
  'gh project item-list 1',
  'gh ruleset list',
  'gh ruleset view 1',
  'gh ruleset check',
  'gh search issues sample',
  'gh status',
  'gh config get editor',
  'gh config list',
  'gh alias list',
  'gh extension list',
  'gh browse --no-browser',
  'gh --version',
  'gh pr merge --help',
  'gh help',
  'gh api repos/example/project',
  'sha=$(git rev-parse HEAD); gh api "repos/example/project/commits/$sha"',
  'E=repos/example/project; gh api "$E"',
  'gh api repos/example/project --jq "$FILTER"',
])('allows read-only gh: %s', (command) => {
  bunTest.expect(kind(command)).toBe('allow');
});

bunTest.test.each([
  'gh pr merge 1',
  'gh pr close 1',
  'gh pr edit 1 --title x',
  'gh pr comment 1 -b x',
  'gh pr review 1 --approve',
  'gh pr create --fill',
  'gh pr ready 1',
  'gh pr reopen 1',
])('asks before a pull request write: %s', (command) => {
  bunTest.expect(kind(command)).toBe('ask');
});

bunTest.test.each([
  'gh issue create --title x',
  'gh issue close 1',
  'gh issue edit 1',
  'gh issue comment 1 -b x',
  'gh issue delete 1',
  'gh issue transfer 1 example/other',
  'gh issue lock 1',
  'gh repo delete example/project --yes',
  'gh repo edit --description x',
  'gh repo archive example/project',
  'gh repo create example/new',
  'gh repo fork example/project',
  'gh repo rename new-name',
  'gh repo sync',
  'gh repo deploy-key add key.pub',
  'gh release create v1',
  'gh release delete v1',
  'gh release upload v1 file',
  'gh release edit v1',
  'gh run delete 1',
  'gh secret set NAME',
  'gh secret delete NAME',
  'gh variable set NAME',
  'gh variable delete NAME',
  'gh ssh-key add key.pub',
  'gh ssh-key delete 1',
  'gh gpg-key add key.asc',
  'gh gpg-key delete 1',
  'gh auth login',
  'gh auth logout',
  'gh auth refresh',
  'gh auth setup-git',
  'gh auth token',
  'gh codespace delete',
  'gh codespace create',
  'gh codespace stop',
  'gh codespace ssh',
  'gh cache delete 1',
  'gh label delete bug',
  'gh label create bug',
  'gh label edit bug',
  'gh gist create f',
  'gh gist delete abc',
  'gh gist edit abc',
  'gh project create --owner example',
  'gh project delete 1',
  'gh project edit 1',
  'gh project item-add 1 --url x',
  'gh project item-delete 1',
  'gh browse',
  'gh config set editor vim',
  'gh copilot',
  'gh preview prompter',
  'gh pr view 1 --web',
  'gh pr view 1 -w',
  'gh skill install example/project',
])('denies gh write or GUI surface: %s', (command) => {
  bunTest.expect(kind(command)).toBe('deny');
});

bunTest.test.each([
  'gh run rerun 1',
  'gh run rerun 1 --failed',
  'gh run cancel 1',
  'gh workflow run ci.yml',
  'gh workflow run ci.yml --ref main',
  'gh workflow enable ci.yml',
  'gh workflow disable ci.yml',
])('asks before a workflow run change: %s', (command) => {
  bunTest.expect(kind(command)).toBe('ask');
});

bunTest.test('the workflow run prompt names the action and a read-only alternative', () => {
  const decision = decideBash('gh run rerun 1', {}, { cwd: '/tripwire-policy-fixture' });

  bunTest.expect(JSON.stringify(decision)).toContain('gh run rerun');
  bunTest.expect(JSON.stringify(decision)).toContain('gh run view|list');
});

const SHA = '0123456789abcdef0123456789abcdef01234567';

bunTest.test.each([
  `gh pr merge 12 --match-head-commit ${SHA}`,
  `gh pr merge 12 --squash --match-head-commit ${SHA}`,
  `gh pr merge 12 --match-head-commit=${SHA} --delete-branch`,
  `gh pr merge --squash 12 --match-head-commit ${SHA} -R example/project`,
  `gh pr merge 12 --repo example/project --match-head-commit ${SHA} --auto`,
  `gh pr merge 12 --match-head-commit ${SHA} --subject "chore: land the change" --body "Fictional body"`,
])('allows a merge that pins the head commit: %s', (command) => {
  bunTest.expect(kind(command)).toBe('allow');
});

bunTest.test.each([
  // No pin, a short or non-hex pin, or a pin that is computed.
  'gh pr merge 12',
  'gh pr merge 12 --squash --delete-branch',
  'gh pr merge 12 --match-head-commit abc1234',
  `gh pr merge 12 --match-head-commit ${SHA.toUpperCase()}`,
  `gh pr merge 12 --match-head-commit ${SHA}0`,
  'gh pr merge 12 --match-head-commit',
  'gh pr merge 12 --match-head-commit "$SHA"',
  'gh pr merge 12 --match-head-commit $(git rev-parse HEAD)',
  // The pull request or the repository is not a literal.
  `gh pr merge --match-head-commit ${SHA}`,
  `gh pr merge "$PR" --match-head-commit ${SHA}`,
  `gh pr merge 12 13 --match-head-commit ${SHA}`,
  `gh pr merge example/project#12 --match-head-commit ${SHA}`,
  `gh pr merge https://github.com/example/project/pull/12 --match-head-commit ${SHA}`,
  `gh pr merge 12 --match-head-commit ${SHA} -R "$REPO"`,
  `gh pr merge 12 --match-head-commit ${SHA} -R example`,
  `gh pr merge 12 --match-head-commit ${SHA} --repo ../other`,
  // `--admin` skips the branch rules.
  `gh pr merge 12 --admin --match-head-commit ${SHA}`,
])('still asks for a merge without a complete pin: %s', (command) => {
  bunTest.expect(kind(command)).toBe('ask');
});

bunTest.test('the pull request prompt tells the agent how to avoid it', () => {
  const decision = decideBash('gh pr merge 12', {}, { cwd: '/tripwire-policy-fixture' });

  bunTest.expect(JSON.stringify(decision)).toContain('--match-head-commit');
  bunTest.expect(JSON.stringify(decision)).toContain('update-branch');
});

bunTest.test('gh pr checkout asks instead of denying', () => {
  bunTest.expect(kind('gh pr checkout 1')).toBe('ask');
});

bunTest.test.each([
  "gh alias set m 'api graphql -f q=x'",
  'gh alias set --shell m "gh api -X DELETE repos/o/r"',
  'gh alias set m "!rm -rf x"',
  "gh alias set pv 'pr view'",
  'gh alias import aliases.yml',
  'gh alias delete m',
  "gh alias set m 'api repos/o/r -X DELETE'; gh m",
  'gh m',
  'gh co 1',
  'gh dash',
  'gh stack',
  'gh my-extension run',
  'gh extension exec api -X DELETE repos/o/r',
  'gh extension install example/gh-thing',
  'gh extension upgrade --all',
  'gh extension remove thing',
  'gh extension create thing',
  'gh ext install example/gh-thing',
  'gh extensions exec api repos/o/r',
  'gh $SUB list',
  'gh --repo example/project pr view 1',
])('denies alias, extension and unknown subcommand: %s', (command) => {
  bunTest.expect(kind(command)).toBe('deny');
});

bunTest.test.each([
  'gh api $(echo -X DELETE repos/o/r)',
  'gh api "$ENDPOINT"',
  'gh api $ARGS',
  'gh api repos/o/r -H "$HEADER"',
  'gh api repos/o/r --method "$(echo DELETE)"',
  'gh api "$(echo repos/o/r)" -f a=b',
  'gh api -H "X-HTTP-Method-Override: DELETE" repos/o/r',
  "gh api -H 'x-method-override: DELETE' repos/o/r",
  "gh api --header='X-HTTP-Method: PATCH' repos/o/r",
  'gh api repos/o/r -X delete',
  'gh api repos/o/r -X post',
  'gh api repos/o/r --method=DELETE',
  'gh api repos/o/r -XPOST',
  'gh api repos/o/r -XPUT',
  'gh api repos/o/r --input -',
  'gh api repos/o/r --input body.json',
  'gh api repos/o/r -F body=@file.json',
  'gh api -X GET repos/o/r --method DELETE',
])('denies gh api bypass: %s', (command) => {
  bunTest.expect(kind(command)).toBe('deny');
});

bunTest.test('computed gh api endpoint names the literal-binding fix', () => {
  const decision = decideBash('gh api "$ENDPOINT"', {}, { cwd: '/tripwire-policy-fixture' });

  bunTest.expect(JSON.stringify(decision)).toContain('gh-api-computed');
});

bunTest.test('alias denial tells the agent not to use gh alias', () => {
  const decision = decideBash("gh alias set m 'pr view'", {}, { cwd: '/tripwire-policy-fixture' });

  bunTest.expect(JSON.stringify(decision)).toContain('must not use `gh alias`');
});

bunTest.test('a tripwire-allow comment cannot lift gh policy denials', () => {
  bunTest.expect(kind('gh extension exec api repos/o/r # tripwire-allow: approved')).toBe('deny');
  bunTest.expect(kind('gh pr merge 1 # tripwire-allow: approved')).toBe('ask');
});
