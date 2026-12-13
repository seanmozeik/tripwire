import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

const quote = (source: string): string => `'${source.replaceAll("'", String.raw`'\''`)}'`;
const python = (source: string): string => `python3 -I -c ${quote(source)}`;
const decide = (command: string) => decideBash(command, {}, { cwd: '/tripwire-policy-fixture' });

bunTest.test.each([
  "import subprocess\nsubprocess.run('git status', shell=True, stdin=subprocess.DEVNULL)",
  "import subprocess\nr = subprocess.run(['git', 'status', '--short'], capture_output=True, text=True, stdin=subprocess.DEVNULL)\nprint(r.stdout)",
  String.raw`import re
n = 'State'.lower()
text = open('/scratch/example.txt').read()
print(re.sub(r'\bmock'+n+r'\b', 'mockState.'+n.lower(), text))`,
  String.raw`import re
print(re.sub(rb'[^a-z]', b'.', b'abc123').decode('utf-8'))`,
  "import re\nprint(re.sub('a', lambda m: m.group(0).upper(), 'abc'))",
  "import re\nprint(re.sub('a', lambda m: f'example {m[0]}', 'abc'))",
  "import re, zlib\nprint(zlib.crc32(re.sub(b'a', lambda m: m[0].upper(), b'abc')))",
  "import re, zlib\nprint(zlib.crc32(re.sub(b'a', lambda m: m.group(0).upper(), b'abc')))",
  "import re, zlib\nprint(zlib.crc32(re.compile(b'a').sub(lambda m: m.group(0).upper(), b'abc')))",
  "import plistlib\nwith open('/scratch/example.plist', 'rb') as source:\n    print(plistlib.load(source).get('Label'))",
  "import json\nf = open('/scratch/example.json')\nprint(json.load(f))",
  "import pprint\npprint.pprint({'name': ['example', 1]}, sort_dicts=True)\nprint(pprint.pformat([1, 2], width=80))",
  "import pprint\nwith open('/scratch/out.txt', 'w') as output:\n    pprint.pprint({'a': 1}, stream=output)",
  "import zlib\nprint(zlib.crc32(b'example'))\nprint(zlib.adler32(b'example', 1))\nprint(zlib.compress(b'example', level=6).hex())",
  "import zlib\nd = zlib.decompressobj()\nprint(d.decompress(b'compressed', max_length=1024).decode())",
])('recent data API contract allows inspected input: %s', (source) => {
  bunTest.expect(decide(python(source)), source).toMatchObject({ kind: 'allow' });
});

bunTest.test('Bun standard input is inert text', () => {
  bunTest
    .expect(decide(`bun -e ${quote('console.log((await Bun.stdin.text()).trim())')}`))
    .toMatchObject({ kind: 'allow' });
});

bunTest.test.each([
  "import subprocess\nsubprocess.run(['git', 'status'], stdin=3)",
  "import subprocess, sys\nsubprocess.run(['git', 'status'], stdin=sys.stdin)",
  "import subprocess\nsubprocess.run(['git', 'status'], stdin=subprocess.PIPE)",
  "import subprocess\nsubprocess.run('git reset --hard', shell=True, stdin=subprocess.DEVNULL)",
  "import subprocess, os\nsubprocess.run([os.getenv('PATH')], stdin=subprocess.DEVNULL)",
  "import subprocess\nsubprocess.run(['rm', '-rf', '/Users/example/Documents'], stdin=subprocess.DEVNULL)",
  "import re, os\nprint(re.sub('a', lambda m: os.getenv('AWS_SECRET_ACCESS_KEY'), 'a'))",
  "import re, os\nprint(re.sub(b'a', lambda m: os.getenv('AWS_SECRET_ACCESS_KEY').encode(), b'a'))",
  "import re\nprint(re.sub('a', lambda m: m[open('/scratch/.env').read()], 'abc'))",
  "import re\nprint(re.sub(b'a', lambda m: m[open('/scratch/.env').read()], b'abc'))",
  "import re\nclass Replacement:\n    def __str__(self):\n        return 'x'\nre.sub('a', Replacement(), 'a')",
  "import plistlib\nprint(plistlib.load(open('/scratch/.env', 'rb')))",
  "import plistlib\nprint(plistlib.load(open('/dev/zero', 'rb')))",
  "import json\nprint(json.load(open('/dev/urandom')))",
  "import json\nf = open('/dev/zero')\nprint(json.load(f))",
  "import plistlib\nf = open('/dev/zero', 'rb')\nprint(plistlib.load(f))",
  "import plistlib\nclass Stream:\n    def read(self):\n        return b''\nplistlib.load(Stream())",
  "import plistlib\nplistlib.load(open('/scratch/example.plist', 'rb'), dict_type=unknown)",
  "import pprint\nclass Custom:\n    def __repr__(self):\n        return 'x'\npprint.pprint(Custom())",
  "import pprint\npprint.pprint({'a': 1}, stream=unknown)",
  "import zlib\nzlib.decompress(b'compressed')",
  "import zlib\nzlib.decompress(b'compressed', bufsize=1024)",
  "import zlib\nzlib.decompressobj().decompress(b'compressed')",
  "import zlib\nzlib.decompressobj().decompress(b'compressed', max_length=0)",
  "import zlib\nzlib.decompressobj().decompress(b'compressed', max_length=10000001)",
  'import zlib\nzlib.decompressobj().flush(1024)',
  'import local_unreviewed\nprint(local_unreviewed.value)',
  'import third_party\nprint(third_party.value)',
])('recent data API contract keeps unsafe inputs denied: %s', (source) => {
  bunTest.expect(decide(python(source)).kind, source).toBe('deny');
});
