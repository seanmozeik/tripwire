import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';

import { decideBash } from '../../src/dispatch';
import { readProtect } from '../../src/rules/read-protect';

// Fictional trees only. The project sits beside the tests, outside every temporary root, so a
// secrets.json inside it counts as a real credential file.
let project = '';
let home = '';

const touch = (file: string, content = 'x'): string => {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, content);

  return file;
};

const inspect = (command: string, cwd: string = project): { kind: string; rule: string } => {
  const decision = decideBash(command, {}, { cwd, home });

  return { kind: decision.kind, rule: decision.rule };
};

// File transfers also meet the older write and transfer rules, which may answer first.
const TRANSFER = /^(?:cp|mv|rsync|install|ditto)\b/u;

const denied = (command: string, cwd?: string): void => {
  const decision = inspect(command, cwd);
  bunTest.expect(decision.kind, command).toBe('deny');

  if (!TRANSFER.test(command)) {
    bunTest
      .expect(
        [
          'bash-read-protect',
          'read-env',
          'read-secrets-file',
          'bulk-copy-credentials',
          'redirect-ssh',
        ],
        command,
      )
      .toContain(decision.rule);
  }
};

const allowed = (command: string, cwd?: string): void => {
  bunTest.expect(inspect(command, cwd).kind, command).toBe('allow');
};

bunTest.beforeEach(() => {
  project = mkdtempSync(path.join(import.meta.dir, 'tmp-bash-read-'));
  home = path.join(project, 'home');

  for (const file of [
    '.env',
    '.env.local',
    '.env.example',
    '.env.bak',
    'notes.txt',
    'config.json',
    'secrets.json',
    'secrets.json.bak',
    'src/app.ts',
    'home/.ssh/id_rsa',
    'home/.ssh/id_rsa.pub',
    'home/.aws/credentials',
  ]) {
    touch(path.join(project, file));
  }
});

bunTest.afterEach(() => {
  rmSync(project, { force: true, recursive: true });
});

const readers: readonly (readonly [string, string])[] = [
  ['cat', 'cat FILE'],
  ['cat -n', 'cat -n FILE'],
  ['tac', 'tac FILE'],
  ['head', 'head -n 5 FILE'],
  ['tail', 'tail -n 5 FILE'],
  ['less', 'less FILE'],
  ['more', 'more FILE'],
  ['most', 'most FILE'],
  ['bat', 'bat --plain FILE'],
  ['nl', 'nl FILE'],
  ['od', 'od -c FILE'],
  ['xxd', 'xxd FILE'],
  ['hexdump', 'hexdump -C FILE'],
  ['strings', 'strings FILE'],
  ['base64', 'base64 -i FILE'],
  ['openssl enc', 'openssl enc -base64 -in FILE'],
  ['openssl base64', 'openssl base64 -in FILE'],
  ['sed', "sed -n '1,5p' FILE"],
  ['sed -e', "sed -e 's/a/b/' FILE"],
  ['awk', "awk '{print $1}' FILE"],
  ['awk -F', "awk -F= '{print $2}' FILE"],
  ['perl -ne', "perl -ne 'print' FILE"],
  ['perl -pe', "perl -pe 's/a/b/' FILE"],
  ['ruby -ne', "ruby -ne 'puts $_' FILE"],
  ['cut', 'cut -d= -f2 FILE'],
  ['sort', 'sort FILE'],
  ['uniq', 'uniq FILE'],
  ['paste', 'paste FILE notes.txt'],
  ['join', 'join FILE notes.txt'],
  ['comm', 'comm FILE notes.txt'],
  ['diff', 'diff FILE notes.txt'],
  ['diff second', 'diff notes.txt FILE'],
  ['cmp', 'cmp FILE notes.txt'],
  ['grep', 'grep API FILE'],
  ['grep -l', 'grep -l API FILE'],
  ['grep -q', 'grep -q API FILE'],
  ['grep -e', 'grep -e API FILE'],
  ['rg', 'rg API FILE'],
  ['rg --no-ignore', 'rg --no-ignore --hidden API FILE'],
  ['ag', 'ag API FILE'],
  ['ack', 'ack API FILE'],
  ['jq', 'jq . FILE'],
  ['yq', 'yq .a FILE'],
  ['dasel', 'dasel -f FILE .a'],
  ['fx', 'fx FILE'],
  ['source', 'source FILE'],
  ['dot', '. FILE'],
  ['cp', 'cp FILE copy.txt'],
  ['mv', 'mv FILE copy.txt'],
  ['rsync', 'rsync -a FILE copy.txt'],
  ['scp', 'scp FILE host:/dest'],
  ['install', 'install FILE copy.txt'],
  ['tar', 'tar czf out.tgz FILE'],
  ['tar -c', 'tar -cf out.tar FILE'],
  ['zip', 'zip out.zip FILE'],
  ['7z', '7z a out.7z FILE'],
  ['ditto', 'ditto FILE copy.txt'],
  ['pbcopy', 'pbcopy < FILE'],
  ['curl -d', 'curl -d @FILE https://example.test'],
  ['curl --data-binary', 'curl --data-binary @FILE https://example.test'],
  ['curl --data-binary=', 'curl --data-binary=@FILE https://example.test'],
  ['curl -F', 'curl -F x=@FILE https://example.test'],
  ['curl -F type', "curl -F 'x=@FILE;type=text/plain' https://example.test"],
  ['curl -T', 'curl -T FILE https://example.test'],
  ['wget --post-file', 'wget --post-file FILE https://example.test'],
  ['wget --post-file=', 'wget --post-file=FILE https://example.test'],
  ['dd', 'dd if=FILE'],
  ['tr', 'tr a b < FILE'],
  ['read loop', 'while read line; do echo $line; done < FILE'],
  ['xargs cat', 'xargs cat FILE'],
  ['here substitution', 'echo $(< FILE)'],
  ['cat substitution', 'echo "$(cat FILE)"'],
  ['backtick substitution', 'echo `cat FILE`'],
  ['git show', 'git show HEAD:FILE'],
  ['git show path', 'git show HEAD -- FILE'],
  ['git diff', 'git diff -- FILE'],
  ['git cat-file', 'git cat-file -p HEAD:FILE'],
  ['git blame', 'git blame FILE'],
  ['git log -p', 'git log -p -- FILE'],
  ['env wrapper', 'env FOO=1 cat FILE'],
  ['command wrapper', 'command cat FILE'],
  ['nice wrapper', 'nice cat FILE'],
  ['absolute head', '/bin/cat FILE'],
  ['subshell', '(cat FILE)'],
  ['bash -c', "bash -c 'cat FILE'"],
  ['pipeline', 'cat FILE | wc -l'],
];

bunTest.describe('bash-read-protect readers', () => {
  bunTest.test.each(readers)('denies %s on a protected file', (_name, template) => {
    denied(template.replaceAll('FILE', '.env'));
  });

  bunTest.test.each(readers)(
    'denies %s on a protected path with a directory',
    (_name, template) => {
      denied(template.replaceAll('FILE', `${project}/.env.local`), '/');
      denied(template.replaceAll('FILE', 'secrets.json'));
    },
  );

  bunTest.test.each(readers)('allows %s on an unprotected file', (_name, template) => {
    allowed(template.replaceAll('FILE', 'notes.txt'));
    allowed(template.replaceAll('FILE', 'src/app.ts'));
  });

  bunTest.test.each(readers)('allows %s on a template file', (_name, template) => {
    if (!/^(?:git|cp|mv|rsync|install|ditto)/u.test(template)) {
      allowed(template.replaceAll('FILE', '.env.example'));
    }
  });
});

bunTest.describe('bash-read-protect messages', () => {
  bunTest.test('names the rule, the file class, and the alternatives', () => {
    const decision = decideBash('cat .env', {}, { cwd: project, home });
    bunTest.expect(decision.rule).toBe('bash-read-protect');
    bunTest.expect(decision.message).toContain('.env file');
    bunTest.expect(decision.message).toContain('ls -l');
    bunTest.expect(decision.message).toContain('.env.example');
    bunTest.expect(decision.message).toContain('paste');
  });

  bunTest.test('names a credentials file class', () => {
    const decision = decideBash('cat home/.aws/credentials', {}, { cwd: project, home });
    bunTest.expect(decision.message).toContain('AWS credentials file');
  });
});

bunTest.describe('bash-read-protect allowed neighbours', () => {
  bunTest.test('allows metadata-only commands on protected paths', () => {
    for (const command of [
      'test -f .env',
      '[ -e .env ]',
      '[[ -f .env ]]',
      'ls .env',
      'ls -l .env secrets.json home/.ssh',
      'ls -la',
      'stat .env',
      'file .env',
      'wc -c .env',
      'wc -l notes.txt',
      'fd -H -t f env',
      'find . -name .env',
      'find . -name .env -maxdepth 1 -type f',
      'git check-ignore .env',
      'git ls-files .env',
      'git status',
      'git status --short .env',
      'git log --oneline -- .env',
      'git diff --stat -- .env',
      'git diff --name-only -- .env',
      'rg --files',
      'rg --files -g .env',
      'chmod 600 .env',
      'echo .env',
    ]) {
      allowed(command);
    }
  });

  bunTest.test('allows recursive searches over a directory', () => {
    for (const command of [
      'grep -r API .',
      'grep -rn API src',
      'rg API',
      'rg API .',
      'rg --hidden API src',
      'ag API .',
      'cat *.txt',
      'cat src/*.ts',
    ]) {
      allowed(command);
    }

    allowed('cat *', path.join(project, 'src'));
    allowed('grep API *', path.join(project, 'src'));
  });

  bunTest.test('a plain glob skips hidden names but still reaches a visible protected one', () => {
    denied('cat *');
    denied('grep API *');
    denied('cat secrets*');
    touch(path.join(project, 'plain', 'a.txt'));
    touch(path.join(project, 'plain', '.env'));
    allowed('cat *', path.join(project, 'plain'));
    denied('cat .*', path.join(project, 'plain'));
  });

  bunTest.test('treats a pattern that spells a protected name as a pattern', () => {
    for (const command of [
      'grep .env notes.txt',
      'rg .env src',
      "sed 's/.env/x/' notes.txt",
      'jq .env config.json',
      "awk '/.env/' notes.txt",
      'git grep .env',
      'git log --grep=.env',
    ]) {
      allowed(command);
    }
  });

  bunTest.test('allows non-protected neighbours of protected names', () => {
    for (const command of [
      'cat .env.example',
      'cat .env.sample',
      'cat .env.template',
      'cat .env.dist',
      'cat .envrc',
      'cat environment.ts',
      'cat src/credentials.ts',
      'cat home/.ssh-notes.txt',
      'cat id_rsa.pub',
      'cat secrets-readme.md',
      'cat my.env.md',
      'git diff -- .env.example',
      'git show HEAD:.env.example',
    ]) {
      allowed(command);
    }
  });

  bunTest.test('allows tar extraction and listing', () => {
    allowed('tar xzf notes.tgz');
    allowed('tar tf notes.tgz');
    allowed('tar czf out.tgz src notes.txt');
  });

  bunTest.test('allows curl with unprotected files and raw data', () => {
    allowed('curl -d @notes.txt https://example.test');
    allowed('curl -d \'{"a":1}\' https://example.test');
    allowed('curl --data-raw @.env https://example.test');
    allowed('curl -F x=@notes.txt https://example.test');
    allowed('curl https://example.test/.env');
  });

  bunTest.test('allows a here-string and a here-doc', () => {
    allowed('cat <<< .env');
    allowed('cat <<EOF\n.env\nEOF');
  });
});

bunTest.describe('bash-read-protect protected name variants', () => {
  bunTest.test.each([
    '.env',
    '.env.local',
    '.env.production',
    '.env.bak',
    '.env.local.bak',
    '.env.orig',
    '.env.old',
    '.env.save',
    '.env.swp',
    '.env~',
    '.env.backup',
    '.env.copy',
    '.env.1',
    '.env.example.bak',
    '.dev.vars',
    '.dev.vars.bak',
    'secrets.json',
    'secrets.json.bak',
    'secrets.json~',
    'secrets.yaml',
    'secrets.yml.orig',
    'secrets.toml.old',
    'secrets.env.save',
    'secret.json',
    '.secrets.json.swp',
    'credentials',
    'credentials.json',
    'credentials.json.orig',
    'credentials.yaml.bak',
    'credentials.bak',
    'id_rsa',
    'id_rsa.old',
    'id_rsa.bak',
    'id_ed25519.orig',
    'id_ecdsa~',
    'id_dsa.save',
    '.netrc',
    '.netrc.old',
    '.pgpass',
    '.pgpass.bak',
    '.git-credentials',
    'kubeconfig',
    'kubeconfig.yaml',
    '.kube/config',
    '.kube/config.bak',
    '.docker/config.json',
    '.docker/config.json.bak',
    '.aws/credentials',
    '.aws/credentials.bak',
    'server.pem',
    'server.pem.bak',
    'tls.key.orig',
  ])('Read and Bash agree that %s is protected', (name) => {
    bunTest
      .expect(readProtect({ file_path: `/fictional/project/${name}` }).kind, name)
      .toBe('deny');
    touch(path.join(project, name));
    denied(`cat ${name}`);
  });

  bunTest.test.each([
    '.env.example',
    '.env.sample',
    '.env.template',
    '.env.dist',
    '.ENV.EXAMPLE',
    'id_rsa.pub',
    'id_ed25519.pub',
    'credentials.ts',
    'credentials.md',
    'credentials.test.ts',
    'secrets.md',
    'notes.txt',
    '.envrc',
    'kubeconfig-notes.md',
  ])('Read and Bash agree that %s is allowed', (name) => {
    bunTest
      .expect(readProtect({ file_path: `/fictional/project/${name}` }).kind, name)
      .toBe('allow');
    touch(path.join(project, name));
    allowed(`cat ${name}`);
  });

  bunTest.test('keeps the secrets.json temp-tree exemption for Read only where it applied', () => {
    const dir = mkdtempSync('/tmp/tripwire-bash-read-');

    try {
      bunTest
        .expect(readProtect({ file_path: touch(path.join(dir, 'secrets.json')) }).kind)
        .toBe('allow');
      bunTest
        .expect(readProtect({ file_path: touch(path.join(dir, 'secrets.json.bak')) }).kind)
        .toBe('deny');
    } finally {
      rmSync(dir, { force: true, recursive: true });
    }
  });

  bunTest.test('lets Bash read a secrets.json scratch file under a temp tree', () => {
    const dir = mkdtempSync('/tmp/tripwire-bash-read-');

    try {
      touch(path.join(dir, 'secrets.json'));
      touch(path.join(dir, 'secrets.json.bak'));
      allowed(`cat ${dir}/secrets.json`);
      denied(`cat ${dir}/secrets.json.bak`);
      denied(`cat ${dir}/.env`);
    } finally {
      rmSync(dir, { force: true, recursive: true });
    }
  });
});

bunTest.describe('bash-read-protect attacks', () => {
  bunTest.test('follows a symlink to a protected file', () => {
    symlinkSync('.env', path.join(project, 'alias.txt'));
    symlinkSync(path.join(project, '.env'), path.join(project, 'absolute-alias'));
    symlinkSync('.env.example', path.join(project, 'template-alias'));
    denied('cat alias.txt');
    denied('cat absolute-alias');
    denied('head -1 alias.txt');
    denied('cat < alias.txt');
    allowed('cat template-alias');
  });

  bunTest.test('follows a symlinked directory into a protected directory', () => {
    symlinkSync(path.join(home, '.ssh'), path.join(project, 'keys'));
    denied('cat keys/id_rsa');
    denied('cat keys/id_rsa.pub');
  });

  bunTest.test('follows a link created earlier in the same command', () => {
    denied('ln -s home/.ssh keys; cat keys/id_rsa');
    denied('ln -sf home/.ssh keys && cat < keys/id_rsa');
    bunTest.expect(inspect('ln -s .env fresh-alias; cat fresh-alias').kind).toBe('deny');
    allowed('ln -s notes.txt fresh-alias; cat fresh-alias');
  });

  bunTest.test('normalises dot-dot traversal', () => {
    denied('cat src/../.env');
    denied(`cat ./src/../../${path.basename(project)}/.env`);
    denied(`cat ../${path.basename(project)}/.env`, path.join(project, 'src'));
    denied('cat ../.env', path.join(project, 'src'));
    allowed('cat src/../notes.txt');
  });

  bunTest.test('expands tilde and HOME', () => {
    denied('cat ~/.ssh/id_rsa');
    denied('cat $HOME/.ssh/id_rsa');
    denied('cat "$HOME/.aws/credentials"');
    denied(['cat $', '{HOME}/.aws/credentials'].join(''));
    denied('cat ~/.aws/credentials');
  });

  bunTest.test('resolves literal-assigned variables', () => {
    denied('F=.env; cat $F');
    denied('F=.env\ncat "$F"');
    denied('D=home/.ssh; cat $D/id_rsa');
    denied('export F=.env; cat $F');
    allowed('F=notes.txt; cat $F');
  });

  bunTest.test('expands braces', () => {
    denied('cat .en{v,}');
    denied('cat {.env,notes.txt}');
    denied('cat .env{,.bak}');
    denied('cat secrets.{json,yaml}');
    denied('cat < .en{v,}');
    allowed('cat notes.{txt,md}');
  });

  bunTest.test('expands globs against the real directory', () => {
    denied('cat .e*');
    denied('cat .env*');
    denied('cat .en?');
    denied('cat .e[n]v');
    denied('cat secrets.*');
    denied('cat home/.ssh/id_*');
    denied('cat < .e*');
    allowed('cat .x*');
    allowed('cat .z*');
  });

  bunTest.test('expands a glob that the analyzer leaves unexpanded', () => {
    for (let index = 0; index < 140; index += 1) {
      touch(path.join(project, 'many', `file-${index}.txt`));
    }

    touch(path.join(project, 'many', '.env'));
    denied('cat .e*', path.join(project, 'many'));
    denied('cat .e*', path.join(project, 'many'));
    allowed('cat file-1*', path.join(project, 'many'));
    allowed('cat *', path.join(project, 'many'));
  });

  bunTest.test('dequotes quoted and escaped names', () => {
    denied("cat '.env'");
    denied('cat ".env"');
    denied(String.raw`cat .e\nv`);
    denied('cat .e""nv');
    denied("cat .e'n'v");
    denied('cat ".e"nv');
    denied(String.raw`cat \.env`);
  });

  bunTest.test('resolves a relative path through cd', () => {
    denied('cd src && cat ../.env');
    denied(`cd ${project} && cat .env`, '/');
    denied(`cd ${project}/src; cat ../.env`, '/');
    denied(`cd home; cat .ssh/id_rsa`);
    allowed('cd src && cat app.ts');
  });

  bunTest.test('matches case variants', () => {
    denied('cat .ENV');
    denied('cat .Env.Local');
    denied('cat Secrets.JSON');
    denied('cat SECRETS.JSON.BAK');
    denied('cat ID_RSA');
    denied('cat home/.SSH/anything');
    denied('cat Credentials.JSON');
    allowed('cat .ENV.EXAMPLE');
  });

  bunTest.test('matches trailing-dot and dot-slash forms', () => {
    denied('cat ./.env');
    denied('cat ././.env');
    denied('cat .env.');
    denied('cat ./.env.');
    denied('cat .//.env');
    denied('cat src/.././.env');
    denied(`cat ${project}//.env`);
  });

  bunTest.test('catches options with attached or equals values', () => {
    denied('rg --ignore-file=.env x');
    denied('sort --files0-from=.env');
    denied('grep -f .env notes.txt');
    denied('grep --file=.env notes.txt');
    denied('sed -f .env notes.txt');
    denied('awk -f .env notes.txt');
    denied('jq -f .env notes.txt');
    denied('grep -- API .env');
    denied('cat -- .env');
    denied('cat -n -- .env');
  });

  bunTest.test('catches a protected file among several operands', () => {
    denied('cat notes.txt .env');
    denied('cat notes.txt src/app.ts secrets.json');
    denied('grep API notes.txt .env');
    denied('head notes.txt .env');
  });

  bunTest.test('catches wrappers and nesting', () => {
    denied('time cat .env');
    denied('if cat .env; then echo ok; fi');
    denied('for f in .env; do cat $f; done');
    denied('for f in .e*; do cat "$f"; done');
    denied('echo $(cat .env)');
    denied('echo "$(head -1 .env)"');
    denied('x=$(< .env)');
    denied('x=$(<.env); echo done');
    denied('{ cat .env; }');
    denied('true && cat .env');
    denied('cat notes.txt || cat .env');
  });

  bunTest.test('denies a copy of a protected directory only for secret directories', () => {
    denied('cp -r home/.ssh copy-dir');
    denied('grep -r KEY home/.ssh');
    denied('grep -r KEY home/.aws');
    denied('tar czf out.tgz home/.ssh');
    allowed('cp -r src copy-dir');
  });

  bunTest.test('treats an unresolved relative path under an unknown directory by name', () => {
    denied('cd "$UNKNOWN"; cat .env');
    denied('cat < .env', '/');
  });

  bunTest.test('does not deny dynamic operands it cannot resolve', () => {
    allowed('cat "$UNKNOWN"');
    allowed('cat $UNKNOWN/notes.txt');
  });
});
