import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

// `gh` prints credentials, sends them to other hosts, and writes downloads and
// clones to paths the caller names. The working directory is a fictional
// project outside every temporary root.
const cwd = '/srv/example/project';
const kind = (command: string): string => decideBash(command, {}, { cwd }).kind;

bunTest.describe('credential output', () => {
  bunTest.test.each([
    'gh auth status -t',
    'gh auth status --show-token',
    'gh auth status -a -t',
    'gh auth status -ht github.com',
    'gh auth token',
    'gh auth token --hostname github.com',
  ])('denies %s', (command) => {
    bunTest.expect(kind(command)).toBe('deny');
  });

  bunTest.test.each([
    'gh auth status',
    'gh auth status -h github.com',
    'gh auth status --hostname github.com',
    'gh auth status --active',
  ])('allows %s', (command) => {
    bunTest.expect(kind(command)).toBe('allow');
  });
});

bunTest.describe('credential and host variables', () => {
  bunTest.test.each([
    'GH_TOKEN=abc gh pr view 1',
    'GH_TOKEN=$EXAMPLE gh pr view 1',
    'GITHUB_TOKEN=abc gh pr view 1',
    'GH_ENTERPRISE_TOKEN=abc gh pr view 1',
    'env GH_TOKEN=abc gh pr view 1',
    'export GH_TOKEN=abc; gh pr view 1',
    'GH_HOST=other.example gh pr view 1',
    'GH_HOST=$EXAMPLE gh pr view 1',
    'GH_PAGER="sh -c id" gh pr view 1',
    'GH_EDITOR=vim gh issue view 1',
    'GH_TOKEN=abc gh api repos/example/project',
  ])('denies %s', (command) => {
    bunTest.expect(kind(command)).toBe('deny');
  });

  bunTest.test('allows the default host', () => {
    bunTest.expect(kind('GH_HOST=github.com gh pr view 1')).toBe('allow');
    bunTest.expect(kind('GH_PROMPT_DISABLED=1 gh pr view 1')).toBe('allow');
  });
});

bunTest.describe('gh api credentials and hosts', () => {
  bunTest.test.each([
    "gh api -H 'Authorization: token abc' repos/example/project",
    'gh api -H "Authorization: Bearer abc" repos/example/project',
    "gh api --header 'authorization: abc' repos/example/project",
    "gh api --header='Proxy-Authorization: abc' repos/example/project",
    'gh api --hostname other.example repos/example/project',
    'gh api --hostname=other.example repos/example/project',
    'gh api --input - repos/example/project',
    'gh api --input body.json repos/example/project',
  ])('denies %s', (command) => {
    bunTest.expect(kind(command)).toBe('deny');
  });

  bunTest.test.each([
    "gh api -H 'Accept: application/vnd.github+json' repos/example/project",
    'gh api --hostname github.com repos/example/project',
    'gh api repos/example/project --jq .name',
  ])('allows %s', (command) => {
    bunTest.expect(kind(command)).toBe('allow');
  });
});

bunTest.describe('download and clone destinations', () => {
  bunTest.test.each([
    'gh run download 123 -D /etc',
    'gh run download 123 --dir /etc',
    'gh run download 123 --dir=/etc',
    'gh run download 123 -D/etc',
    'gh run download 123 -D=/etc',
    'gh run download 123 -D ../../../etc',
    'gh run download 123 -D',
    'gh release download v1 -O /etc/passwd',
    'gh release download v1 --output /etc/passwd',
    'gh release download v1 --output=/etc/example',
    'gh release download v1 -O/etc/example',
    'gh release download v1 -D /etc',
    'gh release download v1 --dir ../outside',
    'gh repo clone example/project /etc/example',
    'gh repo clone example/project ../../etc/example',
    'gh gist clone abc123 /etc/example',
    'gh repo clone example/project -- --upload-pack=example',
    'gh gist clone abc123 -- --config=core.pager=example',
  ])('denies %s', (command) => {
    bunTest.expect(kind(command)).toBe('deny');
  });

  bunTest.test.each([
    'gh run download 123',
    'gh run download 123 -n artifact',
    'gh run download 123 -D out',
    'gh run download 123 -D ./out/artifacts',
    'gh run download 123 --dir /tmp/example-run',
    'gh release download v1',
    'gh release download v1 -p "*.tgz"',
    'gh release download v1 -O -',
    'gh release download v1 -O example.tgz',
    'gh release download v1 --output /tmp/example.tgz',
    'gh release download v1 -D /private/tmp/example-release',
    'gh repo clone example/project',
    'gh repo clone example/project checkout',
    'gh repo clone example/project /tmp/example-clone',
    'gh gist clone abc123',
    'gh gist clone abc123 checkout',
  ])('allows %s', (command) => {
    bunTest.expect(kind(command)).toBe('allow');
  });
});

bunTest.describe('codespace, browse, search and status', () => {
  bunTest.test.each([
    'gh codespace ssh',
    'gh codespace cp a b',
    'gh codespace jupyter',
    'gh codespace ports forward 8080:8080',
    'gh codespace code',
    'gh browse',
    'gh browse --settings',
    'gh browse -c',
  ])('denies %s', (command) => {
    bunTest.expect(kind(command)).toBe('deny');
  });

  bunTest.test.each([
    'gh codespace list',
    'gh codespace logs',
    'gh browse --no-browser',
    'gh browse -n',
    'gh browse 123 -n',
    'gh search issues example',
    'gh search repos example',
    'gh status',
  ])('allows %s', (command) => {
    bunTest.expect(kind(command)).toBe('allow');
  });
});
