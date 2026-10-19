import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

// Shapes of ordinary awk, sed, perl and ruby one-liners that the opaque-program denylist once
// refused. A word inside a quoted literal, a regex body or a comparison is data. Only a real exec
// or file construct counts. Every name below is fictional.
const cwd = '/srv/example/project';
const kind = (command: string): string => decideBash(command, {}, { cwd }).kind;

const allowed = (commands: readonly string[]): void => {
  for (const command of commands) {
    bunTest.expect([command, kind(command)]).toEqual([command, 'allow']);
  }
};

const denied = (commands: readonly string[]): void => {
  for (const command of commands) {
    bunTest.expect([command, kind(command)]).toEqual([command, 'deny']);
  }
};

bunTest.describe('awk programs', () => {
  bunTest.test('allows comparisons, regex literals, plain getline and quoted text', () => {
    allowed([
      String.raw`awk '{v=$2; sub(/GiB/,"",v); print $1, $2, $5, (v+0>5.7?"ABOVE":"ok")}'`,
      String.raw`bash ./tools/probe.sh 'a|b' 1 2>&1 | awk '{print $1} /LEASE|EDGE/'`,
      String.raw`awk '/^=== /{hdr=$0; getline; print substr(hdr,5,24) " | " substr($0,1,160)}' notes.txt`,
      String.raw`awk '$1 > 5 && /a>b/ {print $2}' data.txt`,
      String.raw`awk -F: '{ if ($3 >= 1000) print $1 }' data.txt`,
      String.raw`awk '{ x = $2 / 2; print x }' data.txt`,
      String.raw`awk '{print "needs system( and > in text"}' data.txt`,
      String.raw`awk '{print > "/dev/stderr"}' data.txt`,
      String.raw`awk 'NR==1{getline line; print line}' data.txt`,
    ]);
  });

  bunTest.test('denies commands, file reads and file writes', () => {
    denied([
      `awk 'BEGIN{system("id")}'`,
      `awk '{print > "/Users/example/.zshrc"}' data.txt`,
      `awk '{print >> "/Users/example/.zshrc"}' data.txt`,
      `awk '{print $1 > $2}' data.txt`,
      `awk '{printf("%s\\n", $1) > "out"}' data.txt`,
      `awk '{print $1 | "sh"}' data.txt`,
      `awk '{print | "cat"}' data.txt`,
      `awk 'BEGIN{"id" | getline x; print x}'`,
      `awk 'BEGIN{getline x < "/Users/example/.ssh/id_rsa"; print x}'`,
      `awk 'BEGIN { while ((getline line < "other.txt") > 0) print line }'`,
      `awk 'BEGIN{print ENVIRON["HOME"]}'`,
      `awk -i inplace '{print}' data.txt`,
    ]);
  });
});

bunTest.describe('sed scripts', () => {
  bunTest.test('allows words inside patterns, replacements, text and labels', () => {
    allowed([
      String.raw`sed -i "/^| Example Row/ s/|  |  | 2026-10-16 14:13 |\$/| a | e | w | system |/" notes.md`,
      `sed -n '/exec/,/write/p' notes.md`,
      `sed 's/a/write e id/' notes.md`,
      `sed 'a text with e id and w file' notes.md`,
      `sed ':a;N;$!ba;s/\\n/ /g' notes.md`,
      `sed -e :a -e '$!N;s/\\n//;ta' notes.md`,
      `sed -n 'l 5;5p' notes.md`,
      `sed '/x/{p;q}' notes.md`,
      `sed -n '2,~4p;0~3p' notes.md`,
      `sed -n '#c\np' notes.md`,
      'sed -n -l 5 p notes.md',
    ]);
  });

  bunTest.test('allows a computed line number in an address before p, d or q', () => {
    allowed([
      `n=$(rg -n 'main' src/app.ts | cut -d: -f1); sed -n "\${n},$((n+25))p" src/app.ts`,
      `sed -n "$(rg -n 'main' src/app.ts | cut -d: -f1),+40p" src/app.ts`,
      `for l in 10 20; do sed -n "$((l-1)),$((l+8))p" src/app.ts; done`,
      `p(){ f=$1; a=$2; b=$3; sed -n "\${a},\${b}p" $f; }; p src/app.ts 1 5`,
      `sed -n "$(date +%s)d" src/app.ts`,
    ]);
  });

  bunTest.test('allows an unquoted expansion only as a line number before p, d or q', () => {
    allowed([
      `n=$(rg -n 'main' src/app.ts | cut -d: -f1); sed -n \${n},$((n+1))p src/app.ts`,
      `n=$(rg -n 'main' src/app.ts | cut -d: -f1); sed -n 1,\${n}p $f`,
    ]);

    denied([
      `n=$(echo p); sed -n \${n}e src/app.ts`,
      `n=$(echo p); sed -n \${n}w src/app.ts`,
      `n=$(echo p); sed -n s/a/\${n}/ src/app.ts`,
      `n=$(echo p); sed \${n} src/app.ts`,
      `n=$(echo p); sed -n 1,\${n}w out.txt src/app.ts`,
    ]);
  });

  bunTest.test('allows computed text inside a regex or a replacement', () => {
    allowed([
      `T=$(date -u +%H:%M); sed -i "/^| Example/ s/| *|\\$/| $T |/" notes.md`,
      `for r in 1 2; do cat log.txt | sed "s/^/run $r: /"; done`,
      `f=$(fd -a one.txt .); sed "/$f/d" notes.md`,
      `rg -c x log.txt | sed "s/^ *\\([0-9]*\\)/$((1+1))+\\1/"`,
    ]);
  });

  bunTest.test('denies exec and file commands at command position', () => {
    denied([
      `sed 's/a/b/e' notes.md`,
      `sed 's/a/b/gw out.txt' notes.md`,
      `sed 's/a/b/w /Users/example/f' notes.md`,
      `sed '1e id' notes.md`,
      `sed 'w /Users/example/f' notes.md`,
      `sed 'W /Users/example/f' notes.md`,
      `sed 'r /Users/example/.ssh/id_rsa' notes.md`,
      `sed -e 'R /Users/example/.ssh/id_rsa' notes.md`,
      `sed 'y/abc/xyz/;e id' notes.md`,
      `sed ':a;e id' notes.md`,
      `sed 'b end; e id' notes.md`,
      `sed -n '1p' notes.md -e 'e id'`,
      `sed -l 5 'e id' notes.md`,
      `sed -i '' 's/a/b/e' notes.md`,
      `sed -e p -e 'w out' notes.md`,
    ]);
  });

  bunTest.test('denies a placeholder where it could be a command or a flag', () => {
    denied([
      `c=$(echo p); sed "$c" notes.md`,
      `c=$(echo p); sed "1\${c} id" notes.md`,
      `c=$(echo p); sed -n "$(echo 1)e id,+4p" notes.md`,
      `c=$(echo p); sed -n "$(echo 1),+4e" notes.md`,
      `c=$(echo p); sed "s/a/b/$c" notes.md`,
      `c=$(echo p); sed -n $c notes.md`,
      `c=$(echo p); sed $c notes.md`,
      `args=$(echo -e); sed -i $args notes.md`,
    ]);
  });
});

bunTest.describe('perl programs', () => {
  bunTest.test('allows substitutions and matches that name a risky word in their text', () => {
    allowed([
      `perl -pi -e 's/open\\(\\)/close()/g' src/app.ts`,
      `perl -0pi -e 's{imagegen/v3";}{other-v3";}; s/\\$\\{stem\\}\\.png/x/' src/app.ts`,
      `perl -pi -e 's/a/$1 link/g; s/b/c/' src/a.ts src/b.ts`,
      `perl -ne 'print if /open|link|system/' log.txt`,
      `perl -ne 'print "system\\n" if /a/' log.txt`,
      `perl -pi -e 's/reader\\.pending\\(\\)/reader.pending/g' test/*.ts`,
      `perl -0pi -e 's|a\\n\\nb|c|' notes.md && tail -2 notes.md`,
      `perl -pi -e 's/a/b/' "$f"`,
      `perl -pi -e 's/a/uc($1)/e' src/app.ts`,
      String.raw`perl -0pi -e 's/x\(\x27(a|b)\x27\) => \{\n(  c = .*?\n)\n/"$2\nd(\x27$1\x27) => {\n"/ges' src/app.ts`,
    ]);
  });

  bunTest.test('denies code, interpolated code and the e flag', () => {
    denied([
      `perl -e 'system("id")'`,
      `perl -E 'exec "sh"'`,
      `perl -e 'open(F, "|id")'`,
      `perl -e 'qx(id)'`,
      "perl -e 'print `id`'",
      `perl -pe 'BEGIN{unlink "x"}' log.txt`,
      `perl -pi -e 's/x/open("|id")/e' src/app.ts`,
      `perl -pi -e 's{a}{system("id")}ee' src/app.ts`,
      `perl -pi -e 's/a/$1/ee' src/app.ts`,
      "perl -pi -e 's/a/`id`/e' src/app.ts",
      `perl -pi -e 's/a/"x" . system("id")/ge' src/app.ts`,
      `perl -pi -e 's/a/"@{[ system(q(id)) ]}"/e' src/app.ts`,
      `perl -pi -e 's/a/@{[ system q(id) ]}/' src/app.ts`,
      `perl -pi -e 's/a/\${\\ system("id")}/' src/app.ts`,
      `perl -e 'print "@{[ system(q(id)) ]}"'`,
      `perl -pi -e 's/(?{ system("id") })/x/' src/app.ts`,
      `perl -e '$h{s}=1; print 1/2; system("id")'`,
      `perl -pi $opts -e 's/a/b/' src/app.ts`,
      `perl -pi -e $code src/app.ts`,
    ]);
  });

  bunTest.test('still checks the files an in-place edit writes', () => {
    denied([
      `perl -pi -e 's/a/b/' ~/.zshrc`,
      `perl -0pi -e 's/a/b/' .env`,
      `perl -pi -e 's/a/b/' src/a.ts ~/.zshrc`,
    ]);
  });
});

bunTest.describe('ruby programs', () => {
  bunTest.test('allows pure and read-only calls on a literal relative path', () => {
    allowed([
      `ruby -ryaml -e 'd = YAML.safe_load(File.read(".github/workflows/ci.yml"), aliases: true); puts d["jobs"].keys.inspect'`,
      `ruby -e 'puts File.basename("a/b.rb") + "system"'`,
    ]);
  });

  bunTest.test('denies exec, writes and reads outside a plain relative path', () => {
    denied([
      `ruby -e 'system("id")'`,
      `ruby -e 'File.delete("x")'`,
      `ruby -e 'File.write("x", "y")'`,
      `ruby -e 'puts File.read("/Users/example/.ssh/id_rsa")'`,
      `ruby -e 'puts File.read(".env")'`,
      `ruby -e 'puts File.read("../outside.txt")'`,
      `ruby -e '%x{id}'`,
      `ruby -e 'puts "#{system(%q(id))}"'`,
      "ruby -e '`id`'",
    ]);
  });
});

bunTest.describe('awk script files with computed operands', () => {
  bunTest.test('allows -f with a variable path and computed data-file operands', () => {
    allowed([
      String.raw`D=/srv/example/work; awk -f "$D/filter.awk" "$D/input.txt" "$D/other.txt"`,
      String.raw`D=/srv/example/work; git diff -U0 | awk -f "$D/lines.awk" > /srv/example/out.txt`,
    ]);
  });

  bunTest.test('still denies a computed program text and awk exec constructs', () => {
    denied([
      String.raw`P='BEGIN{system("id")}'; awk "$P" data.txt`,
      String.raw`awk 'BEGIN{system("id")}' data.txt`,
    ]);
  });
});
