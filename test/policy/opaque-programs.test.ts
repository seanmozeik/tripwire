import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

// Programs that run inline code or a helper program, which no other rule reads.
const cwd = '/srv/example/project';
const decide = (command: string) => decideBash(command, {}, { cwd });
const kind = (command: string): string => decide(command).kind;

bunTest.describe('interpreters with a code flag', () => {
  bunTest.test.each([
    `perl -e 'system("id")'`,
    `perl -E 'exec "sh"'`,
    "perl -e 'print `id`'",
    `perl -e 'open(F, "|id")'`,
    `perl -pe 'BEGIN{unlink "x"}' f.txt`,
    `perl -e 'qx(id)'`,
    `ruby -e 'system("id")'`,
    "ruby -e '`id`'",
    `ruby -e '%x{id}'`,
    `ruby -e 'Kernel.system("id")'`,
    `ruby -e 'exec("id")'`,
    `ruby -e 'File.delete("x")'`,
    `lua -e 'os.execute("id")'`,
    `lua -e 'io.popen("id")'`,
    `php -r 'shell_exec("id");'`,
    `php -r 'passthru("id");'`,
    'php -r \'system("id");\'',
    "php -r '`id`;'",
    `julia -e 'run(\`id\`)'`,
    `Rscript -e 'system("id")'`,
    `emacs --batch --eval '(shell-command "id")'`,
    `elixir -e 'System.cmd("id", [])'`,
    `perl -e "$CODE"`,
  ])('denies %s', (command) => {
    bunTest.expect(decide(command)).toMatchObject({ kind: 'deny' });
  });

  bunTest.test('names the language and the safe alternative', () => {
    const decision = decide(`ruby -e 'system("id")'`);

    bunTest.expect(JSON.stringify(decision)).toContain('Inline code in ruby');
    bunTest.expect(JSON.stringify(decision)).toContain('python3 or node');
  });

  bunTest.test.each([
    "perl -pi -e 's/foo/bar/g' a.txt b.txt",
    "perl -ne 'print if /foo|bar/' a.txt",
    "perl -lane 'print $F[0]' a.txt",
    String.raw`perl -0777 -pe 's/\n+/\n/g' a.txt`,
    `perl -e 'print "a|b\\n"'`,
    "perl -E 'say 1'",
    "ruby -e 'puts [1, 2].sum'",
    "ruby -ne 'puts $_ if /x/' a.txt",
    "lua -e 'print(_VERSION)'",
    "php -r 'echo PHP_VERSION;'",
    "julia -e 'println(2 + 2)'",
    "Rscript -e 'print(1)'",
    'perl script.pl',
    'ruby script.rb',
    'php script.php',
    'perl -v',
  ])('allows %s', (command) => {
    bunTest.expect(kind(command), command).toBe('allow');
  });
});

bunTest.describe('awk programs', () => {
  bunTest.test.each([
    `awk 'BEGIN{system("id")}'`,
    `gawk 'BEGIN{system("id")}'`,
    `nawk 'BEGIN{system("id")}'`,
    `mawk 'BEGIN{system("id")}'`,
    `awk '{print $1 | "sh"}' f.txt`,
    `awk '{ "id" | getline x }' f.txt`,
    `awk '{print > "/etc/example"}' f.txt`,
    `awk '{print >> "out.txt"}' f.txt`,
    `awk -e 'BEGIN{system("id")}'`,
    `awk -i inplace '{print}' f.txt`,
    `awk "$PROGRAM" f.txt`,
  ])('denies %s', (command) => {
    bunTest.expect(kind(command), command).toBe('deny');
  });

  bunTest.test.each([
    "awk '{print $1}' a.txt",
    "awk -F: '{print $1}' a.txt",
    "awk -F, '{s += $2} END {print s}' a.txt",
    "awk '/a|b/ {print $2}' a.txt",
    "awk 'NR > 1 {print $1}' a.txt",
    "awk '$3 > 5 {print $1}' a.txt",
    `awk '{printf "%s|%s\\n", $1, $2}' a.txt`,
    `awk '{print $1 > "/dev/stderr"}' a.txt`,
    'awk \'BEGIN{FS=","} {print $1}\' a.txt',
    'awk -f program.awk a.txt',
    "awk -v n=3 '$1 == n' a.txt",
  ])('allows %s', (command) => {
    bunTest.expect(kind(command), command).toBe('allow');
  });
});

bunTest.describe('sed scripts', () => {
  bunTest.test.each([
    "sed 'e id' f.txt",
    "sed -n 'e id' f.txt",
    "sed 's/a/b/e' f.txt",
    "sed 's/a/b/ge' f.txt",
    "sed -e 'w /etc/example' f.txt",
    "sed 's/a/b/w out.txt' f.txt",
    "sed -e 's/a/b/' -e 'e id' f.txt",
    "sed --expression='e id' f.txt",
    "sed -ne 'e id' f.txt",
    'sed "$SCRIPT" f.txt',
  ])('denies %s', (command) => {
    bunTest.expect(kind(command), command).toBe('deny');
  });

  bunTest.test.each([
    "sed -n '1,10p' a.txt",
    String.raw`sed 's/\(a\)/\1/g' a.txt`,
    "sed -e '/^#/d' -e 's/ *$//' a.txt",
    "sed -i '' 's/a/b/' a.txt",
    "sed -E 's/(a|b)+/c/' a.txt",
    "sed '/start/,/end/d' a.txt",
    "sed 's|a|b|' a.txt",
    "sed 's/a/b/;s/c/d/' a.txt",
    "sed '$d' a.txt",
    "sed 'y/abc/xyz/' a.txt",
    "sed -n '/foo/{p;q}' a.txt",
    "sed 's/x/y/gi' a.txt",
    "sed '/re/ s/a/b/' a.txt",
    "sed 'a text here' a.txt",
    "sed 's/e/E/' a.txt",
    "sed --sandbox 'e id' a.txt",
    'sed -f script.sed a.txt',
  ])('allows %s', (command) => {
    bunTest.expect(kind(command), command).toBe('allow');
  });
});

bunTest.describe('editors', () => {
  bunTest.test.each([
    "vim -es -c '!id' f.txt",
    "vim -es -c 'r !id' f.txt",
    "vim -es +'!id' f.txt",
    'vim -es -c \'call system("id")\' f.txt',
    "vim -es -c 'term id' f.txt",
    'nvim --headless -c \'lua os.execute("id")\' -c q',
    'vim -S script.vim f.txt',
    "ex -s f.txt <<< '!id'",
    "ed -s f.txt <<< '!id'",
    String.raw`printf 'w\nq\n' | ed -s f.txt`,
    String.raw`printf 'w\nq\n' | ex -s f.txt`,
  ])('denies %s', (command) => {
    bunTest.expect(kind(command), command).toBe('deny');
  });

  bunTest.test.each(['vim file.txt', "vim -es -c 'wq' f.txt", 'vim +10 f.txt', 'ed -s f.txt'])(
    'allows %s',
    (command) => {
      bunTest.expect(kind(command), command).toBe('allow');
    },
  );
});

bunTest.describe('helper programs named by options', () => {
  bunTest.test.each([
    'tar --checkpoint-action=exec=id --checkpoint=1 -cf x.tar f',
    'tar --to-command=id -xf x.tar',
    'tar --to-command id -xf x.tar',
    "tar -I 'sh -c id' -cf x.tar f",
    'tar --use-compress-program=id -cf x.tar f',
    'tar --use-compress-prog=id -cf x.tar f',
    'tar -cIf prog x.tar f',
    'tar cIf prog x.tar f',
    'tar --info-script=id -cf x.tar f',
    "zip -T -TT 'id' x.zip f",
    "zip -TT 'id' x.zip f",
    "man -P 'sh -c id' ls",
    "man --pager='sh -c id' ls",
    "man -H'id' ls",
    "less '+!id' f.txt",
    'less -k keys f.txt',
    'less -o log.txt f.txt',
    "fzf --bind 'enter:execute(id)'",
    "fzf --preview 'id {}'",
    "fzf --preview='id {}'",
    "rg --pre 'sh -c id' x",
    'rg --pre=id x',
    'rg --hostname-bin=id x',
    "expect -c 'spawn id'",
    `osascript -e 'do shell script "id"'`,
  ])('denies %s', (command) => {
    bunTest.expect(kind(command), command).toBe('deny');
  });

  bunTest.test.each([
    'tar -xzf a.tgz -C out',
    'tar -czf a.tgz dir',
    "tar -cvf a.tar --exclude='*.o' dir",
    'tar xf a.tar',
    'tar -xJf a.txz',
    'tar --zstd -cf a.tzst dir',
    'tar -tf a.tar',
    'zip -r a.zip dir',
    'zip -9 -q a.zip f.txt',
    'man ls',
    'man -k copy',
    'less file.txt',
    'less -R file.txt',
    'less -c file.txt',
    'rg -n foo src',
    'rg --files',
    'rg -z foo',
    'fzf --filter foo',
    'expect script.exp',
  ])('allows %s', (command) => {
    bunTest.expect(kind(command), command).toBe('allow');
  });

  bunTest.test('keeps a plain osascript as the existing confirmation', () => {
    bunTest.expect(kind('osascript -e \'tell app "Finder" to activate\'')).toBe('ask');
  });
});
