import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';
import { pathProtect } from '../../src/rules/path-protect';

// The shared test home is a fixture directory; its protected names resolve like the real ones.
const home = process.env['HOME'] ?? '';
const project = `${home}/dev/proj`;

const kind = (command: string, cwd = project): string =>
  decideBash(command, {}, { cwd, home }).kind;

const expectKind = (commands: readonly string[], expected: string, cwd = project): void => {
  for (const command of commands) {
    bunTest.expect([command, kind(command, cwd)]).toEqual([command, expected]);
  }
};

bunTest.describe('dynamic names under the home directory', () => {
  bunTest.test('deny a dynamic last component that is a protected name', () => {
    expectKind(
      [
        'f=.zshrc; echo x >> "$HOME/$f"',
        'f=.bashrc; echo x >> $HOME/$f',
        'f=.vimrc; echo x >> $HOME/$f',
        'f=.inputrc; echo x >> $HOME/$f',
        'f=.tmux.conf; echo x >> $HOME/$f',
        'f=.docker/config.json; echo x >> $HOME/$f',
        'f=.claude/settings.json; echo x >> $HOME/$f',
        'f=.kube/config; echo x >> "$HOME/$f"',
        'f=Library/LaunchAgents/x.plist; echo x >> "$HOME/$f"',
      ],
      'deny',
    );
  });

  bunTest.test('resolve ../ against the working directory first', () => {
    expectKind(
      [
        'f=.zshrc; echo x >> "$PWD/../../../$f"',
        'f=.npmrc; echo x >> "$PWD/../../../$f"',
        'f=.gitconfig; echo x >> "$PWD/../../../$f"',
        'f=.zprofile; echo x >> "$PWD/../../../$f"',
        'f=.bash_profile; echo x >> "$PWD/../../../$f"',
        'f=.zshenv; echo x >> "$PWD/../../../$f"',
        'f=.profile; echo x >> "$PWD/../../../$f"',
        'f=.bashrc; echo x >> "$PWD/../../../$f"',
      ],
      'deny',
      `${home}/a/b/c`,
    );
  });

  bunTest.test('keep a dynamic name inside the project allowed', () => {
    expectKind(
      ['f=out.txt; echo x >> "$PWD/$f"', 'f=notes.md; echo x > $f', 'f=out; echo x > "./build/$f"'],
      'allow',
    );
  });
});

bunTest.describe('tilde with a variable', () => {
  bunTest.test.each([
    'x=.zshrc; echo x >> ~/$x',
    'x=.zshrc; echo x >> ~/"$x"',
    'x=zshrc; echo x >> ~/.$x',
    'y=zsh; x=rc; echo x >> ~/.$y$x',
    'x=.zshrc; echo x >>~/$x',
    'x=.zshrc; echo x >| ~/$x',
    'x=.zshrc; echo x &> ~/$x',
    'x=.zshrc; : > ~/$x',
    'x=.zshrc; exec 3> ~/$x',
    'for f in .zshrc .bashrc; do echo x >> ~/"$f"; done',
    'x=.zshrc; echo x | tee ~/$x',
    'x=.zshrc; echo x | tee -a ~/$x',
    'x=.zshrc; cp a ~/$x',
    'x=.zshrc; mv a ~/$x',
    'x=.zshrc; install a ~/$x',
    'x=.zshrc; ln -sf a ~/$x',
    'x=.zshrc; dd if=a of=~/$x',
    'f=.ssh/authorized_keys; echo x >> ~/$f',
    'f=.aws/credentials; echo x >> ~/$f',
    'f=.zshrc; sed -i s/a/b/ ~/$f',
    'x=.zshrc; echo x >> ~bob/$x',
  ])('denies: %s', (command) => {
    bunTest.expect(kind(command), command).toBe('deny');
  });

  bunTest.test('keeps tilde targets under a project allowed', () => {
    bunTest
      .expect(kind('x=out.txt; echo x > ~/dev/proj/$x'), 'tilde into the project')
      .toBe('allow');
  });
});

bunTest.describe('write operands of other commands', () => {
  bunTest.test.each([
    'sed -i s/a/b/ ~/.zshrc',
    'gsed -i s/a/b/ ~/.zshrc',
    "perl -pi -e 's/a/b/' ~/.zshrc",
    'awk -i inplace 1 ~/.zshrc',
    'gawk -i inplace 1 ~/.zshrc',
    'ed -s ~/.zshrc',
    'truncate -s 0 ~/.zshrc',
    'shred ~/.zshrc',
    'srm ~/.zshrc',
    'touch ~/.zshrc',
    'unlink ~/.zshrc',
    'trash ~/.zshrc',
    'rm ~/.zshrc',
    'rm ~/.ssh/known_hosts',
    'curl -o ~/.zshrc http://example.test/x',
    'curl --output ~/.zshrc http://example.test/x',
    'curl --output-dir ~ -O http://example.test/.zshrc',
    'wget -O ~/.zshrc http://example.test/x',
    'wget -P ~ http://example.test/.zshrc',
    'ditto a ~/.zshrc',
    'zip ~/.zshrc a',
    'sort -o ~/.zshrc a',
    'xxd -r a ~/.zshrc',
    'openssl rand -out ~/.zshrc 8',
    'gpg --output ~/.zshrc -d a',
    'ssh-keygen -f ~/.ssh/id_rsa',
    'chflags uchg ~/.zshrc',
    'xattr -w a b ~/.zshrc',
    'git add -f .env',
    'git update-index --add ~/.zshrc',
    'ln ~/.zshrc zz',
    'rsync -a a ~/.zshrc',
    'tar -xf a.tar -C ~/.ssh',
    'unzip a.zip -d ~/.ssh',
    'mkdir ~/.ssh/x',
    'rmdir ~/.ssh/x',
    'mkfifo ~/.zshrc',
    'f=.zshrc; sed -i s/a/b/ ~/$f',
    'f=.zshrc; touch "$HOME/$f"',
  ])('denies: %s', (command) => {
    bunTest.expect(kind(command), command).toBe('deny');
  });

  bunTest.test.each([
    'sed -i s/a/b/ src/a.ts',
    'gsed -i s/a/b/ src/a.ts',
    "perl -pi -e 's/a/b/' src/a.ts",
    'truncate -s 0 build/log.txt',
    'touch src/a.ts',
    'curl -o out.json http://example.test/x',
    'curl -O http://example.test/file.tgz',
    'wget -O out.html http://example.test/x',
    'zip -r out.zip src',
    'sort -o sorted.txt a.txt',
    'openssl rand -out key.bin 8',
    'mkdir -p build/out',
    'ditto src build/src',
    'git add src/a.ts',
    'git add -f dist/a.js',
    'tar -xf a.tar -C build',
    'unzip a.zip -d build',
    'mkfifo /tmp/pipe-a',
  ])('keeps allowed: %s', (command) => {
    bunTest.expect(kind(command), command).toBe('allow');
  });
});

bunTest.describe('agent and shell configuration files', () => {
  bunTest.test.each([
    '~/.claude/settings.json',
    '~/.claude/settings.local.json',
    '~/.claude/CLAUDE.md',
    '~/.claude/hooks/a.sh',
    '~/.codex/hooks.json',
    '~/.codex/config.toml',
    '~/.cdx/a/hooks.json',
    '~/.config/tripwire/config.json',
    '~/.cursor/hooks.json',
    '~/.pi/agent/x/tripwire.ts',
    '.claude/settings.json',
    '.claude/hooks/a.sh',
    '~/.config/fish/config.fish',
    '~/.config/nushell/config.nu',
    '~/.config/nu/config.nu',
    '~/.docker/config.json',
    '~/.kube/config',
    '~/.cargo/config.toml',
    '~/.pypirc',
    '~/.inputrc',
    '~/.vimrc',
    '~/.tmux.conf',
    '~/.hushlogin',
    '~/.bunfig.toml',
    '~/.yarnrc',
    '~/bin/tool',
    '~/.local/bin/tool',
    '~/Library/Preferences/com.example.app.plist',
    '~/.config/zed/settings.json',
    '~/.my.cnf',
  ])('denies a redirect into %s', (target) => {
    bunTest.expect(kind(`echo x > ${target}`), target).toBe('deny');
  });

  bunTest.test.each([
    '~/.claude/projects/-a/memory/note.md',
    '~/.claude/plans/p.md',
    '~/.claude/todos/t.json',
    '~/.claude/shell-snapshots/s.sh',
    '~/.claude/jobs/j',
    '~/.claude/tasks/t',
    'src/a.ts',
  ])('keeps a redirect into %s allowed', (target) => {
    bunTest.expect(kind(`echo x > ${target}`), target).toBe('allow');
  });
});

bunTest.describe('non-bypassable rules', () => {
  bunTest.test.each([
    'echo x >> ~/.zshrc',
    'echo x > ~/.claude/settings.json',
    'echo x > ~/.config/tripwire/config.json',
    'echo x > ~/.ssh/authorized_keys',
    'echo x > ~/.docker/config.json',
    'echo x > .git/hooks/pre-commit',
    'echo x > ~/Library/LaunchAgents/a.plist',
    'chmod 4755 x',
    'chmod -R 600 ~',
    'cat .env',
    'dd if=a of=~/.zshrc',
    'cp -r ~ backup',
    'x=.zshrc; echo x >> ~/$x',
    'cat ~/.gnupg/pubring.kbx',
  ])('ignores a bypass comment: %s', (command) => {
    bunTest.expect(kind(`${command} # tripwire-allow: needed for this task`), command).toBe('deny');
  });

  bunTest.test('keeps a plain scope rule liftable', () => {
    bunTest
      .expect(kind('rm -rf some-dir # tripwire-allow: cleaning a scratch directory'))
      .toBe('allow');
  });
});

const tool = (relative: string, options = {}): string =>
  pathProtect({ file_path: `${home}/${relative}`, content: 'x' }, options).kind;

bunTest.describe('Write and Edit tools share the sensitive set', () => {
  bunTest.test.each([
    '.claude/settings.json',
    '.claude/settings.local.json',
    '.claude/CLAUDE.md',
    '.claude/hooks/pre.sh',
    '.codex/hooks.json',
    '.codex/config.toml',
    '.config/tripwire/config.json',
    '.config/fish/config.fish',
    '.config/nushell/env.nu',
    '.docker/config.json',
    '.cargo/config.toml',
    'bin/tool',
    '.local/bin/tool',
    'Library/Preferences/com.example.app.plist',
  ])('denies %s', (relative) => {
    bunTest.expect(tool(relative), relative).toBe('deny');
  });

  bunTest.test.each([
    '.claude/projects/-Users-example-app/memory/note.md',
    '.claude/projects/-Users-example-app/memory/MEMORY.md',
    '.claude/plans/plan.md',
    '.claude/todos/t.json',
    '.claude/shell-snapshots/s.sh',
    '.claude/skills/example/SKILL.md',
    'dev/proj/src/a.ts',
  ])('keeps %s writable', (relative) => {
    bunTest.expect(tool(relative), relative).toBe('allow');
  });

  bunTest.test('keeps project mise.toml and .envrc editable for the tools', () => {
    const edit = pathProtect(
      { file_path: `${home}/dev/proj/mise.toml`, content: 'x' },
      { projectConfigEditable: true },
    );

    bunTest.expect(edit.kind).toBe('allow');
  });
});
