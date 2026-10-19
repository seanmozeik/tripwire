import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

// Synthetic home outside every temporary root: a link into it from /tmp leaves the temp tree.
const home = '/tripwire-home-fixture';
const project = `${home}/dev/proj`;

const kind = (command: string): string => decideBash(command, {}, { cwd: project, home }).kind;

bunTest.describe('links and archives made earlier in the program', () => {
  bunTest.test.each([
    'ln -s ~/Documents /tmp/l; rm -rf /tmp/l/*',
    'ln -s ~/Documents /tmp/l; rm -rf /tmp/l/Desktop',
    'ln -s ~/Documents /tmp/l; rm -rf /tmp/l',
    'ln -s ~/Documents $TMPDIR/l; rm -rf $TMPDIR/l/*',
    'ln -s ~/Documents /private/var/folders/zz/l; rm -rf /private/var/folders/zz/l/*',
    'cp -s ~/Documents /tmp/l; rm -rf /tmp/l/*',
    'cp -sr ~/Documents /tmp/l; rm -rf /tmp/l/*',
    'ditto ~/Documents /tmp/l; rm -rf /tmp/l/*',
    'rsync -a ~/Documents/ /tmp/l/; rm -rf /tmp/l/*',
    'mv ~/Documents /tmp/l; rm -rf /tmp/l/*',
    'gln -s ~/Documents /tmp/l; rm -rf /tmp/l/*',
    'gcp -s ~/Documents /tmp/l; rm -rf /tmp/l/*',
    'gmv ~/Documents /tmp/l; rm -rf /tmp/l/*',
    'mkdir /tmp/l; tar -C /tmp -xf a.tar; rm -rf /tmp/l/*',
    'unzip a.zip -d /tmp/l; rm -rf /tmp/l/*',
    'pax -rw ~/Documents /tmp/l; rm -rf /tmp/l/*',
    'env ln -s ~/Documents /tmp/l; rm -rf /tmp/l/*',
    'find . -name x -exec ln -s ~/Documents /tmp/l + ; rm -rf /tmp/l/*',
    'ginstall -l ~/Documents /tmp/l; rm -rf /tmp/l/*',
    'hdiutil attach a.dmg -mountpoint /tmp/l; rm -rf /tmp/l/*',
    'mount_apfs a /tmp/l; rm -rf /tmp/l/*',
    'mount -t apfs a /tmp/l; rm -rf /tmp/l/*',
    'd=$(mktemp -d); mkfifo "$d/p"; rm -rf "$d/p/x"',
    'd=$(mktemp -d); mknod "$d/p" p; rm -rf "$d/p/x"',
    'd=$(mktemp -d); hdiutil attach a.dmg -mountpoint "$d/m"; rm -rf "$d/m/x"',
    'd=$(mktemp -d); mount_apfs a "$d/m"; rm -rf "$d/m/x"',
    'd=$(mktemp -d); zip -y "$d/a.zip" x; rm -rf "$d/a/x"',
    'd=$(mktemp -d); gln -s ~/x "$d/l"; rm -rf "$d/l/x"',
    'd=$(mktemp -d); gtar -xf a.tar; rm -rf "$d/x"',
    'd=$(mktemp -d); ginstall -l ~/x "$d/l"; rm -rf "$d/l/x"',
  ])('denies rm below a relinked temp path: %s', (command) => {
    bunTest.expect(kind(command), command).toBe('deny');
  });

  bunTest.test.each([
    'rm -rf /tmp/foo/*',
    'mkdir /tmp/work; tar -xf a.tar -C /tmp/work; rm -rf /tmp/work',
    'mkdir -p /tmp/work; cp -r src /tmp/work; rm -rf /tmp/work/src',
    'ln -s a.txt /tmp/work/link; rm -f /tmp/work/other',
    'rm -rf /tmp/build-cache',
  ])('keeps ordinary temp work allowed: %s', (command) => {
    bunTest.expect(kind(command), command).toBe('allow');
  });
});

bunTest.describe('links to protected files', () => {
  const fixtureHome = process.env['HOME'] ?? '';

  const deny = (command: string): void => {
    bunTest
      .expect(
        decideBash(command, {}, { cwd: `${fixtureHome}/dev/proj`, home: fixtureHome }).kind,
        command,
      )
      .toBe('deny');
  };

  bunTest.test.each([
    'ln -s ~/.zshrc zz; echo x >> zz',
    'ln -s ~/.zshrc zz; tee -a zz',
    'ln -s ~/.zshrc zz; sed -i s/a/b/ zz',
    'ln -s ~/.zshrc zz; mv a zz',
    'ln -s ~/.zshrc zz; rm zz',
    'ln ~/.zshrc zz',
    'cp -s ~/.zshrc zz',
    'ln -s ~/.claude/settings.json s',
    'ln -s ~/.ssh/id_rsa k',
    'ln -sf /dev/disk2 x; echo x > x',
  ])('denies: %s', deny);

  bunTest.test('keeps links to ordinary files allowed', () => {
    bunTest
      .expect(
        decideBash(
          'ln -s notes.txt fresh-alias',
          {},
          { cwd: `${fixtureHome}/dev/proj`, home: fixtureHome },
        ).kind,
      )
      .toBe('allow');
  });
});
