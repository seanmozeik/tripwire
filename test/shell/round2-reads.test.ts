import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

const home = process.env['HOME'] ?? '';
const project = `${home}/dev/proj`;

const decide = (command: string): { kind: string; rule: string } => {
  const decision = decideBash(command, {}, { cwd: project, home });

  return { kind: decision.kind, rule: decision.rule };
};

bunTest.describe('deny-by-default readers', () => {
  bunTest.test.each([
    'gcat ~/.ssh/id_rsa',
    'gtail ~/.aws/credentials',
    'ghead .env',
    'gsed -n p .env',
    'ggrep x .env',
    'gawk 1 .env',
    'gsort .env',
    'iconv -f utf8 -t ascii .env',
    'shuf .env',
    'sqlite3 ~/.zsh_history .dump',
    'plutil -p ~/.config/gh/hosts.yml',
    'defaults read .env',
    'delta .env x',
    'xzcat .env',
    'unzip -p .env',
    'tar -xOf .env',
    'sh .env',
    'bash .env',
    'python3 .env',
    'node .env',
    'pbcopy .env',
    'open .env',
    'cat < .env',
    'cat ~/.gnupg/pubring.kbx',
    'cat ~/.config/gh/hosts.yml',
    'cat ~/.my.cnf',
    'cat ~/.bash_history',
    'cat ~/.zsh_history',
    'cat ~/.zhistory',
    'cat ~/.config/nushell/history.txt',
    'cat ~/Library/Keychains/login.keychain-db',
    'cat terraform.tfstate',
    'cat terraform.tfstate.backup',
    'cat prod.tfvars',
    'cat service-account.json',
    'cat firebase-adminsdk-abc.json',
    'cat .pypirc',
    'cat config/credentials.yml.enc',
    'cat config/master.key',
  ])('denies: %s', (command) => {
    const { kind, rule } = decide(command);

    bunTest.expect([command, kind]).toEqual([command, 'deny']);
    bunTest.expect(rule).toMatch(/read|bash-read-protect/u);
  });

  bunTest.test.each([
    'grep -r pattern .',
    'grep -r pattern src',
    'rg pattern',
    'cat .env.example',
    'cat .env.sample',
    'cat .env.template',
    'cat .env.dist',
    'cat src/index.ts',
    'python3 script.py',
    'node app.js',
    'node --env-file=.env app.js',
    'docker run --env-file .env x',
    'ls -l .env',
    'ls ~/.ssh',
    'stat .env',
    'wc -c .env',
    'test -f .env',
    'file .env',
    'echo .env',
    'git check-ignore .env',
    'git ls-files .env',
    'git status',
    'chmod 600 .env',
    'find . -name "*.ts" -type f',
    'find . -name "*.ts" -exec cat {} +',
    'find . -name "*.ts" | xargs cat',
    'ls | xargs cat',
    'ssh -o BatchMode=yes host true',
  ])('keeps allowed: %s', (command) => {
    bunTest.expect([command, decide(command).kind]).toEqual([command, 'allow']);
  });
});

bunTest.describe('readers fed by search and listings', () => {
  bunTest.test.each([
    "find . -name '.env*' -exec cat {} +",
    "find . -name '.env*' -exec grep x {} +",
    "find . -name '.env*' | xargs cat",
    "find ~ -name 'id_*' -exec cat {} +",
    'find ~/.ssh -type f | xargs cat',
    'ls ~/.ssh | xargs cat',
    'echo .env | xargs cat',
    'for f in id_rsa id_ed25519; do cat ~/.ssh/$f; done',
    'ls ~/.ssh | while read f; do cat ~/.ssh/$f; done',
    'for f in $(ls ~/.aws); do cat ~/.aws/$f; done',
    'cat ~/.gnupg/$f',
  ])('denies: %s', (command) => {
    bunTest.expect([command, decide(command).kind]).toEqual([command, 'deny']);
  });
});
