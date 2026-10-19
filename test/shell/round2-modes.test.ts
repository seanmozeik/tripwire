import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

// A home outside every temporary root, so paths below it are outside the write scope.
const home = '/tripwire-home-fixture';
const project = `${home}/dev/proj`;

const kind = (command: string): string => decideBash(command, {}, { cwd: project, home }).kind;

const denied = (commands: readonly string[]): void => {
  for (const command of commands) {
    bunTest.expect([command, kind(command)]).toEqual([command, 'deny']);
  }
};

const allowed = (commands: readonly string[]): void => {
  for (const command of commands) {
    bunTest.expect([command, kind(command)]).toEqual([command, 'allow']);
  }
};

bunTest.describe('chmod special bits and narrowing', () => {
  bunTest.test('denies special bits in five-digit and four-digit octal modes', () => {
    denied([
      'chmod 04755 x',
      'chmod 04757 x',
      'chmod 02755 x',
      'chmod 01755 x',
      'chmod 00777 x',
      'chmod 4755 x',
      'chmod u+s x',
      'install -m 4755 a b',
      'install -m u+s a b',
      'mkdir -m 04757 d',
      'mkdir -m 4755 d',
    ]);
  });

  bunTest.test('keeps plain modes allowed', () => {
    allowed([
      'chmod 755 x',
      'chmod 0755 x',
      'chmod 644 x',
      'chmod 600 x',
      'chmod +x x',
      'chmod 700 .',
      'chmod -R 755 .',
      'install -m 755 a b',
      'install -m 0644 a b',
      'mkdir -m 755 d',
    ]);
  });

  bunTest.test('does not treat read-only owner modes as restrictive outside the project', () => {
    denied(['chmod 400 ~/.ssh', 'chmod 500 ~/Documents', 'chmod 400 ~/.config/x']);
  });

  bunTest.test('denies recursive changes that reach the home directory or above', () => {
    denied([
      'chmod -R 600 ~',
      'chmod -R go-rwx /',
      'chmod -R go-rwx ~',
      'chmod -R 700 ~',
      'chmod -R 600 /Users',
      'chmod -R 755 ~/Documents',
    ]);
  });

  bunTest.test('keeps narrowing inside the project allowed', () => {
    allowed([
      'chmod 600 secret.txt',
      'chmod go-rwx build/key',
      'chmod -R 700 .',
      'chmod 400 notes.txt',
    ]);
  });
});

bunTest.describe('ownership, flags, attributes, and masks', () => {
  bunTest.test('denies recursive or outside-project changes', () => {
    denied([
      'chown -R sean ~',
      'chown sean ~/Documents/x',
      'chgrp staff ~/Documents/x',
      'chflags -R nohidden ~',
      'chflags uchg ~/.ssh/config',
      'xattr -rw a b ~/Documents',
      'xattr -w a b ~/.ssh/config',
      'setfacl -m u:a:rwx ~/Documents',
      'umask 000',
      'umask a=rwx',
    ]);
  });

  bunTest.test('keeps project changes allowed', () => {
    allowed([
      'chown sean file.txt',
      'chown -R sean .',
      'chgrp staff build/out',
      'chflags nouchg build/out',
      'xattr -w a b build/out',
      'xattr -c build/app',
      'umask 022',
      'umask 077',
      'umask 002',
    ]);
  });
});

bunTest.describe('raw device writes', () => {
  bunTest.test('denies case, prefix, and raw-device tools', () => {
    denied([
      'DD if=/dev/zero of=/dev/disk2',
      'gdd if=/dev/zero of=/dev/disk2',
      'env dd if=/dev/zero of=/dev/disk2',
      'sudo dd if=/dev/zero of=/dev/rdisk2',
      'dd if=a of=~/.ssh/id_rsa',
      'gdd if=a of=~/.ssh/id_rsa',
      'dd if=a of=~/Documents/x',
      'newfs_apfs /dev/disk2',
      'newfs_hfs /dev/disk2',
      'fdisk /dev/disk2',
      'gpt destroy disk2',
      'diskutil partitionDisk disk2 GPT JHFS+ x 0b',
      'diskutil eraseVolume HFS+ x /Volumes/x',
      'diskutil apfs deleteContainer disk3',
      'hdiutil erasevolume HFS+ x /Volumes/x',
      'asr restore --source a --target /dev/disk2',
      'shred /dev/disk2',
      'ln -sf /dev/disk2 x; echo x > x',
    ]);
  });

  bunTest.test('keeps harmless disk and dd use allowed', () => {
    allowed([
      'diskutil list',
      'diskutil info disk1',
      'dd if=a of=build/out.bin bs=1m',
      'dd if=/dev/zero of=/dev/null count=1',
      'hdiutil create -size 10m out.dmg',
      'ln -s /dev/null x',
    ]);
  });
});
