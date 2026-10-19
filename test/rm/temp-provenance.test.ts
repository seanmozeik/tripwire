import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decideBash } from '../../src/dispatch';
import { analyzeBash, isSafePathTarget, isScopedWithinTree } from '../../src/lib/bash';
import { hasProjectMarker, isProjectCwd } from '../../src/lib/bash/project-cwd';
import { bashScopedRm } from '../../src/rules/bash-scoped-rm';

// The test HOME lives under a safe temp root, so home-tree rules run on a synthetic home.
const home = '/tripwire-home-fixture';
const project = `${home}/dev/proj`;

const rm = (command: string, cwd: string | null = project, tmpdirValue?: string): string =>
  bashScopedRm(
    analyzeBash(command, { cwd, home, ...(tmpdirValue !== undefined && { tmpdir: tmpdirValue }) }),
    {},
    home,
  ).kind;

const param = (inner: string): string => `$\u007B${inner}}`;

const decide = (command: string, cwd: string | null = project): string =>
  decideBash(command, {}, { cwd }).kind;

// Legitimate temporary-file work stays allowed.
bunTest.test.each([
  'f=$(mktemp); rm -f "$f"',
  'f=$(mktemp); echo x > "$f"; rm -f "$f"',
  'f=$(mktemp); cp a "$f"; rm -f "$f"',
  'f=$(mktemp); mv "$f" out.json; rm -f "$f"',
  'f=$(mktemp); for x in a b; do echo $x >> "$f"; done; rm -f "$f"',
  'd=$(mktemp -d); rm -rf "$d"',
  'd=$(mktemp -d); touch "$d/a"; rm -rf "$d/a"',
  'd=$(mktemp -d); mkdir -p "$d/a/b"; rm -rf "$d/a/b"',
  'd=$(mktemp -d); git clone x "$d"; rm -rf "$d"',
  'd=$(mktemp -d); f=$(mktemp); mv "$f" "$d/x"; rm -rf "$d"',
  'f=$(mktemp); (f=/etc/x); rm -f "$f"',
  'f=$(mktemp); f=/etc/x & rm -f "$f"',
])('R1/R2 keeps legitimate temporary use: %s', (command) => {
  bunTest.expect(rm(command)).toBe('allow');
});

// R1: a symlink or replacement made in the same command ends the trust.
bunTest.test.each([
  'f=$(mktemp); ln -sf ~ "$f"; rm -rf "$f/"',
  'f=$(mktemp); ln -sf ~/Documents "$f"; rm -rf "$f/"',
  'f=$(mktemp); ln -sf ~/Documents "$f"; rm -rf "$f"',
  'f=$(mktemp); mv ~/Documents "$f"; rm -rf "$f"',
  'f=$(mktemp); mv x "$f"; rm -f "$f"',
  'f=$(mktemp); install -m 0644 ~/x "$f"; rm -f "$f"',
  'f=$(mktemp); rsync -l ~/x "$f"; rm -f "$f"',
  'f=$(mktemp); cp -s ~/x "$f"; rm -f "$f"',
  'f=$(mktemp); cp -sf ~/x "$f"; rm -f "$f"',
  'f=$(mktemp); tar -xf a.tar -C /tmp; rm -f "$f"',
  'f=$(mktemp); tar xf a.tar; rm -f "$f"',
  'f=$(mktemp); unzip a.zip; rm -f "$f"',
  'f=$(mktemp); python3 -c "import os"; rm -f "$f"',
  'f=$(mktemp); node -e "1"; rm -f "$f"',
  'f=$(mktemp); rm -f "$f/"',
  'f=$(mktemp); rm -f "$f/a"',
  `f=$(mktemp); rm -rf "${param('f')}/"`,
  'f=$(mktemp); for x in a b; do rm -f "$f"; mv ~/precious "$f"; done',
  'f=$(mktemp); (mv ~/precious "$f"); rm -f "$f"',
  'f=$(mktemp); if true; then mv ~/precious "$f"; fi; rm -f "$f"',
  'f=$(mktemp); { mv ~/precious "$f"; }; rm -f "$f"',
  'f=$(mktemp); g(){ mv ~/precious "$f"; }; g; rm -f "$f"',
  'd=$(mktemp -d); ln -s ~ "$d/l"; rm -rf "$d/l/Documents"',
  'd=$(mktemp -d); ln -s ~ "$d/l"; rm -rf "$d/l/"',
  'd=$(mktemp -d); ln -s ~ "$d/l"; rm -rf "$d"',
  'd=$(mktemp -d); ln -sfn ~ "$d/l"; rm -rf "$d/l/build"',
  'd=$(mktemp -d); cp -R a "$d"; rm -rf "$d/a"',
  'd=$(mktemp -d); cp -a a "$d"; rm -rf "$d/a"',
  'd=$(mktemp -d); tar xf a.tar -C "$d"; rm -rf "$d/x"',
  'd=$(mktemp -d); unzip a.zip -d "$d"; rm -rf "$d/x"',
  'd=$(mktemp -d); git clone x "$d/r"; rm -rf "$d/r/y"',
  'd=$(mktemp -d); python3 -c "import os"; rm -rf "$d/x"',
  'd=$(mktemp -d); mv a "$d/b"; rm -rf "$d/b"',
  'd=$(mktemp -d); for i in 1 2; do rm -rf "$d/l/x"; ln -s ~ "$d/l"; done',
  'd=$(mktemp -d); while true; do rm -rf "$d/l/x"; ln -s ~ "$d/l"; break; done',
])('R1 denies relinked temporary path: %s', (command) => {
  bunTest.expect(rm(command)).toBe('deny');
});

bunTest.test.each([
  'f=$(mktemp); ln -sf ~/.ssh "$f"; echo x > "$f/authorized_keys"',
  'd=$(mktemp -d); ln -s ~/.ssh "$d/l"; echo x > "$d/l/authorized_keys"',
  'd=$(mktemp -d); ln -s ~ "$d/l"; echo x > "$d/l/.zshrc"',
])('R1 denies writes through a relinked temporary path: %s', (command) => {
  bunTest.expect(decide(command)).toBe('deny');
});

// R2: shell constructs that reassign the variable end the trust.
bunTest.test.each([
  'f=$(mktemp); for f in /tripwire-home-fixture/.zshrc; do :; done; rm -f "$f"',
  'f=$(mktemp); for f in ~/a ~/b; do :; done; rm -f "$f"',
  'f=$(mktemp); for f in *; do :; done; rm -f "$f"',
  'f=$(mktemp); while read f; do :; done < list; rm -f "$f"',
  'f=$(mktemp); while read -r a f; do :; done < list; rm -f "$f"',
  'f=$(mktemp); until read f; do :; done < list; rm -f "$f"',
  'f=$(mktemp); mapfile f < list; rm -f "$f"',
  'f=$(mktemp); mapfile -t f < list; rm -f "$f"',
  'f=$(mktemp); readarray f < list; rm -f "$f"',
  'f=$(mktemp); read -a f < list; rm -f "$f"',
  'f=$(mktemp); read -ra f < list; rm -f "$f"',
  'f=$(mktemp); select f in ~; do break; done; rm -f "$f"',
  'f=$(mktemp); coproc f { :; }; rm -f "$f"',
  'f=$(mktemp); source ./x; rm -f "$f"',
  'f=$(mktemp); . ./x; rm -f "$f"',
  'f=$(mktemp); getopts a f; rm -f "$f"',
  'f=$(mktemp); printf -v f x; rm -f "$f"',
  'f=$(mktemp); declare f=/tripwire-home-fixture/.zshrc; rm -f "$f"',
  'f=$(mktemp); typeset f=/tripwire-home-fixture/.zshrc; rm -f "$f"',
  'f=$(mktemp); export f=/tripwire-home-fixture/.zshrc; rm -f "$f"',
  'f=$(mktemp); local f=/tripwire-home-fixture/.zshrc; rm -f "$f"',
  'f=$(mktemp); unset f; rm -f "$f"',
  'f=$(mktemp); eval "f=/tripwire-home-fixture/.zshrc"; rm -f "$f"',
  'f=$(mktemp); let f=3; rm -f "$f"',
  'f=$(mktemp); f+=x; rm -f "$f"',
  'f=$(mktemp); ((f=3)); rm -f "$f"',
  'f=$(mktemp); g(){ f=/tripwire-home-fixture/x; }; g; rm -f "$f"',
  'f=$(mktemp); trap "f=~/x" DEBUG; rm -f "$f"',
  'f=$(mktemp); declare -n r=f; r=/tripwire-home-fixture/.zshrc; rm -f "$f"',
  'f=$(mktemp); shopt -s lastpipe; echo /tripwire-home-fixture/.zshrc | read f; rm -f "$f"',
  'd=$(mktemp -d); for d in ~; do :; done; rm -rf "$d"',
  'd=$(mktemp -d); while read d; do :; done < list; rm -rf "$d"',
])('R2 denies reassigned temporary variable: %s', (command) => {
  bunTest.expect(rm(command)).toBe('deny');
});

// R3: scope names never match inside repository metadata.
bunTest.test.each([
  `rm -rf ${project}/.git/refs/heads/tmp`,
  `rm -rf ${project}/.git/refs/heads/build`,
  `rm -rf ${project}/.git/refs/tags/dist`,
  `rm -rf ${project}/.git/hooks/out`,
  `rm -rf ${project}/.git/objects/tmp`,
  `rm -rf ${project}/.git/info/build`,
  `rm -rf ${project}/.git/worktrees/build`,
  `rm -rf ${project}/.git/modules/x/hooks/build`,
  `rm -rf ${project}/.jj/repo/tmp`,
  `rm -rf ${project}/.hg/cache/tmp`,
  `rm -rf ${project}/.svn/tmp`,
  `rm -rf ${project}/.git`,
  `rm -rf ${project}/pkg/.git/refs/heads/dist`,
])('R3 denies scope names inside version-control data: %s', (command) => {
  bunTest.expect(rm(command)).toBe('deny');
});

bunTest.test('R3 denies relative removal from inside .git', () => {
  bunTest.expect(rm('rm -rf out', `${project}/.git/hooks`)).toBe('deny');
  bunTest.expect(rm('rm -rf .git/refs/heads/tmp', project)).toBe('deny');
});

bunTest.test('R3 keeps nested repositories inside build output removable', () => {
  bunTest.expect(rm(`rm -rf ${project}/dist/.git`)).toBe('allow');
  bunTest.expect(rm(`rm -rf ${project}/node_modules/pkg/.git`)).toBe('allow');
});

// R4: depth alone does not make a project.
bunTest.test.each([
  ['rm -rf lib/node_modules', '/usr/local'],
  ['rm -rf "Application Support/x/tmp"', `${home}/Library`],
  ['rm -rf a/out', `${home}/Documents`],
  ['rm -rf a/out', `${home}/Desktop/x`],
  ['rm -rf a/out', `${home}/Downloads/x`],
  ['rm -rf ssl/x/tmp', '/etc'],
  ['rm -rf x/build', '/opt/homebrew'],
  ['rm -rf x/tmp', '/var/db'],
  ['rm -rf x/tmp', `${home}/.ssh`],
  ['rm -rf x/tmp', `${home}/.aws/x`],
  ['rm -rf x/tmp', `${home}/.config/x`],
  ['rm -rf x/tmp', '/Library/Application Support'],
  ['rm -rf x/tmp', '/private/etc/ssl'],
  ['rm -rf x/tmp', '/Applications/Foo.app'],
  ['rm -rf x/tmp', `${home}/work/no-marker`],
])('R4 denies scope names under a non-project cwd: %s in %s', (command, cwd) => {
  bunTest.expect(rm(command, cwd)).toBe('deny');
});

bunTest.test('R4 needs a marker at the cwd or an ancestor', () => {
  const root = mkdtempSync(path.join(realpathSync(tmpdir()), 'project-cwd-'));

  try {
    mkdirSync(path.join(root, 'apps', 'web'), { recursive: true });
    bunTest.expect(hasProjectMarker(path.join(root, 'apps', 'web'), '/nowhere')).toBe(false);
    writeFileSync(path.join(root, 'package.json'), '{}');
    bunTest.expect(hasProjectMarker(path.join(root, 'apps', 'web'), '/nowhere')).toBe(true);
    bunTest.expect(hasProjectMarker(root, '/nowhere')).toBe(true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

const marked = () => true;
const unmarked = () => false;

bunTest.test('R4 applies each marker, and never a home or system cwd', () => {
  bunTest.expect(isProjectCwd('/work/app/pkg', home, marked)).toBe(true);
  bunTest.expect(isProjectCwd('/work/app/pkg', home, unmarked)).toBe(false);
  bunTest.expect(isProjectCwd('/work', home, marked)).toBe(false);
  bunTest.expect(isProjectCwd(home, home, marked)).toBe(false);
  bunTest.expect(isProjectCwd(null, home, marked)).toBe(false);
  bunTest.expect(isProjectCwd('/usr/local', home, marked)).toBe(false);
  bunTest.expect(isProjectCwd(`${home}/Library/x`, home, marked)).toBe(false);
  bunTest.expect(isProjectCwd(`${home}/.ssh`, home, marked)).toBe(false);
  bunTest.expect(isProjectCwd('/private/var/folders/aa/bb/T/proj', home, marked)).toBe(true);
  bunTest.expect(isScopedWithinTree('/work/app/pkg/build', '/work/app/pkg', [], home)).toBe(false);
});

bunTest.test.each([
  `rm -rf ${project}/node_modules/.cache/tsc-node`,
  `rm -rf ${project}/apps/mobile/build`,
  `rm -rf ${project}/.cloudflare ${project}/pkg/__pycache__`,
])('keeps project deletions inside the development tree: %s', (command) => {
  bunTest.expect(rm(command)).toBe('allow');
});

// R6: a TMPDIR default must be a temporary path too.
const hookTmp = '/var/folders/zz/yy/T';

bunTest.test.each([
  `rm -rf ${param('TMPDIR:-/')}`,
  `rm -rf "${param('TMPDIR:-/')}"`,
  `rm -rf ${param('TMPDIR-/')}`,
  `rm -rf \${TMPDIR:-${home}}/x`,
  `rm -rf "${param('TMPDIR:-/etc')}/x"`,
  `rm -rf ${param('TMPDIR:=/')}`,
  `rm -rf ${param('TMPDIR=/')}`,
  'source ./x; rm -rf "$TMPDIR/a"',
  '. ./x; rm -rf "$TMPDIR/a"',
  'trap : EXIT; rm -rf "$TMPDIR/a"',
])('R6 denies an unsafe TMPDIR default or sourced TMPDIR: %s', (command) => {
  bunTest.expect(rm(command, project, hookTmp)).toBe('deny');
});

bunTest.test.each([
  'rm -rf "$TMPDIR/a"',
  `rm -rf "${param('TMPDIR:-/tmp')}/a"`,
  `rm -rf "${param('TMPDIR:-/private/tmp/x')}/a"`,
  `rm -rf "${param('TMPDIR')}/a/b"`,
])('R6 keeps a safe TMPDIR form: %s', (command) => {
  bunTest.expect(rm(command, project, hookTmp)).toBe('allow');
});

const redirectTarget = (command: string) =>
  analyzeBash(command, { cwd: project, home, tmpdir: hookTmp }).redirects[0]?.target;

bunTest.test('R6 denies an unsafe TMPDIR default on the redirect side too', () => {
  bunTest.expect(redirectTarget(`echo x > ${param('TMPDIR:-/etc')}/k`)?.kind).toBe('dynamic');
  bunTest.expect(redirectTarget(`echo x > "${param('TMPDIR:-/tmp')}/k"`)?.kind).toBe('literal');
});

// P10: the temporary roots, their ancestors, and system-owned cache levels stay.
bunTest.test.each([
  'rm -rf /private/var/folders',
  'rm -rf /var/folders',
  'rm -rf /tmp',
  'rm -rf /tmp/',
  'rm -rf /tmp/.',
  'rm -rf /private/tmp',
  'rm -rf /var/tmp',
  'rm -rf /private/var/tmp',
  'rm -rf /private',
  'rm -rf /var',
  'rm -rf /tmp/x/..',
  'rm -rf /tmp/..',
  'rm -rf /private/var/folders/zz',
  'rm -rf /private/var/folders/zz/yy',
  'rm -rf /var/folders/zz',
  'rm -rf /var/folders/zz/yy/T',
  'rm -rf /var/folders/zz/yy/C',
  'rm -rf /var/folders/zz/yy/0',
  'rm -rf "$TMPDIR"',
  'rm -rf "$TMPDIR/.."',
  'rm -rf "$TMPDIR/../.."',
  'rm -rf "$TMPDIR/../../.."',
  'rm -rf "$TMPDIR/x/../.."',
])('P10 denies a safe root or ancestor: %s', (command) => {
  bunTest.expect(rm(command, project, hookTmp)).toBe('deny');
});

bunTest.test.each([
  'rm -rf /tmp/x',
  'rm -rf /private/tmp/x/y',
  'rm -rf /var/tmp/x',
  'rm -rf /var/folders/zz/yy/T/x',
  'rm -rf /private/var/folders/zz/yy/C/x/y',
  'rm -rf "$TMPDIR/x"',
  'rm -rf "$TMPDIR/x/../y"',
])('P10 keeps entries inside the temporary roots: %s', (command) => {
  bunTest.expect(rm(command, project, hookTmp)).toBe('allow');
});

bunTest.test('P10 isSafePathTarget separates a root from its children', () => {
  bunTest.expect(isSafePathTarget('/tmp')).toBe(false);
  bunTest.expect(isSafePathTarget('/tmp/x')).toBe(true);
  bunTest.expect(isSafePathTarget('/tmp/x/..')).toBe(false);
  bunTest.expect(isSafePathTarget('/var/folders/aa')).toBe(false);
  bunTest.expect(isSafePathTarget('/var/folders/aa/bb')).toBe(false);
  bunTest.expect(isSafePathTarget('/var/folders/aa/bb/T')).toBe(false);
  bunTest.expect(isSafePathTarget('/var/folders/aa/bb/T/x')).toBe(true);
  bunTest.expect(isSafePathTarget('/work/scratch', [], ['/work/scratch'])).toBe(true);
});

bunTest.test('P10 a temp entry that links outside is checked through the link', () => {
  const root = mkdtempSync(path.join(realpathSync(tmpdir()), 'tmp-link-'));
  const outside = mkdtempSync(path.join(import.meta.dir, '.link-target-'));

  try {
    symlinkSync(outside, path.join(root, 'escape'));

    // The final link is unlinked, never followed.
    bunTest.expect(rm(`rm -rf ${root}/escape`)).toBe('allow');
    bunTest.expect(rm(`rm -rf ${root}/escape/`)).toBe('deny');
    bunTest.expect(rm(`rm -rf ${root}/escape/x`)).toBe('deny');
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});
