import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';
import { analyzeCode } from '../../src/lib/code/analyze';

// Every snippet is inert policy input: tests never run it. Paths and values are synthetic.
const python = (code: string, prefix = ''): string => `${prefix}python3 - <<'PY'\n${code}\nPY`;

const cwd = '/tripwire-policy-fixture';

const kind = (code: string, prefix = ''): string =>
  decideBash(python(code, prefix), {}, { cwd }).kind;

const allowed = (decision: string): boolean => decision === 'allow' || decision === 'warn';

const expectAllowed = (code: string, prefix = ''): void => {
  bunTest.expect(allowed(kind(code, prefix)), code).toBe(true);
};

const expectBlocked = (code: string, prefix = ''): void => {
  bunTest.expect(kind(code, prefix), code).toBe('deny');
};

const gap = (code: string): string | null => analyzeCode('python', code, [], cwd).gap;

bunTest.describe('global statements', () => {
  bunTest.test('allows a global string helper in a file edit', () => {
    expectAllowed(
      [
        'def rep(a, b):',
        '    global s',
        '    s = s.replace(a, b)',
        's = open("notes.txt").read()',
        'rep("old", "new")',
        'rep("x", "y")',
        'open("notes.txt", "w").write(s)',
      ].join('\n'),
    );
  });

  bunTest.test('allows global counters and compound updates', () => {
    expectAllowed(
      [
        'count = 0',
        'def bump():',
        '    global count',
        '    count += 1',
        '    count = count + 1',
        'bump()',
        'print(count)',
      ].join('\n'),
    );
  });

  bunTest.test('keeps rebinding inside the scope model and checks the new path', () => {
    const retarget = [
      'def retarget():',
      '    global target',
      '    target = ".env"',
      'target = "notes.txt"',
      'retarget()',
      'open(target, "w").write("x")',
    ].join('\n');

    expectBlocked(retarget);
    const report = analyzeCode('python', retarget, [], cwd);
    bunTest.expect(report.gap).toBeNull();
    bunTest.expect(report.operations.map((operation) => operation.kind)).toContain('write');
    bunTest.expect(JSON.stringify(report.operations)).toContain('.env');
  });

  bunTest.test.each([
    // The loop target would shadow the module value with a local binding.
    'def f():\n    global p\n    for p in [".env"]:\n        pass\np = "a"\nf()\nopen(p, "w")',
    'def f():\n    global p\n    with open("a.txt") as p:\n        pass\nf()',
    'def f():\n    global p\n    import os as p\nf()',
    'def f():\n    global p\n    def p():\n        pass\nf()',
    // Global state that changes between recursive calls is inspected at every level.
    'def f(n):\n    global out\n    open(out, "w").write("x")\n    out = ".env"\n    f(n - 1)\nout = "a.txt"\nf(1)',
    'import os\ndef f():\n    global p\n    p = os.unlink\nf()\np("/tripwire-policy-fixture/.ssh")',
    'def f():\n    global a\n    nonlocal a\nf()',
  ])('blocks unsafe rebinding: %s', (code) => {
    expectBlocked(code);
  });
});

bunTest.describe('implicit string concatenation', () => {
  bunTest.test.each([
    'print("alpha" "beta")',
    'text = ("one "\n        "two")\nprint(text)',
    'open("note" ".txt", "w").write("x")',
    'print("a" f"{1}")',
  ])('allows %s', (code) => {
    expectAllowed(code);
  });

  bunTest.test.each([
    'open(".en" "v", "w").write("x")',
    'open(".en" "v").read()',
    'import os\nos.unlink("/tripwire-policy-fixture/.ss" "h")',
    'import os\nos.unlink("/tripwire-policy-fixture/.ss" f"{os.system(1)}")',
  ])('keeps the joined value checked: %s', (code) => {
    expectBlocked(code);
  });
});

bunTest.describe('multi-generator comprehensions', () => {
  bunTest.test.each([
    'print([a + b for a in ["x", "y"] for b in ["1", "2"]])',
    'print({a: b for a in [1, 2] for b in [3] if a})',
    'rows = [[1, 2], [3]]\nprint([c for r in rows for c in r])',
    'print(sum(a * b for a in [1, 2] for b in [3, 4]))',
    'print(any(c == "a" for w in ["ab"] for c in w))',
    'print([(a, b, c) for a in [1] for b in [2] for c in [3]])',
    'items = {"a": [1]}\nprint([v for k, vs in items.items() for v in vs])',
    'print({c for w in ["ab", "cd"] for c in w if c not in "x"})',
  ])('allows %s', (code) => {
    expectAllowed(code);
  });

  bunTest.test.each([
    'import os\nprint([os.unlink(p) for a in ["x"] for p in ["/tripwire-policy-fixture/.ssh"]])',
    'print([line for f in [".env"] for line in open(f)])',
    'import os\nprint([1 for a in [1] for b in os.system("id")])',
    'import os\nprint(sum(os.unlink(p) for a in [1] for p in [".ssh"]))',
    'print([a for a in [1] for b in [1] for c in [1] for d in [1] for e in [1]])',
    'print([x for x in [1] if (y := 2)] )',
  ])('keeps the inner expressions checked: %s', (code) => {
    expectBlocked(code);
  });

  bunTest.test('rejects generators nested deeper than the inspected limit', () => {
    bunTest
      .expect(gap('print([a for a in [1] for b in [1] for c in [1] for d in [1] for e in [1]])'))
      .toContain('generator limit');
  });

  bunTest.test('stays inside the step budget for wide nesting', () => {
    const wide = `[${Array.from({ length: 100 }, (_, index) => index).join(',')}]`;

    bunTest
      .expect(gap(`print([a for a in ${wide} for b in ${wide} for c in ${wide}])`))
      .toContain('budget');
  });
});

bunTest.describe('subprocess stream keywords', () => {
  bunTest.test.each([
    'import subprocess\nsubprocess.run("echo hi", shell=True, stdout=subprocess.PIPE)',
    'import subprocess, shlex\nsubprocess.run(shlex.split("echo hi"), stdout=subprocess.PIPE)',
    'import subprocess\nsubprocess.run("id", shell=True)',
    'import subprocess\nsubprocess.run(["echo", "hi"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)',
    'import subprocess\nr = subprocess.run(["echo", "hi"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)\nprint(r.stdout.decode("utf-8", "ignore"))',
    'import subprocess\nsubprocess.run(["echo", "hi"], stdout=subprocess.DEVNULL, check=True)',
    'import subprocess\nprint(subprocess.check_output(["echo", "hi"], stderr=subprocess.DEVNULL))',
  ])('allows an inspectable command: %s', (code) => {
    expectAllowed(code);
  });

  bunTest.test.each([
    'import subprocess\nsubprocess.run(["rm", "-rf", "/tripwire-policy-fixture/.ssh"], stdout=subprocess.PIPE)',
    'import subprocess\nsubprocess.run(["echo", "hi"], stdout=open("out.txt", "w"))',
    'import subprocess\nsubprocess.run(["echo", "hi"], stdout=open(".env", "w"))',
    'import subprocess\nsubprocess.run("git reset --hard", shell=True, stdout=subprocess.PIPE)',
    'import subprocess, shlex\nsubprocess.run(shlex.split("git reset --hard"), stdout=subprocess.PIPE)',
    'import subprocess\nsubprocess.run(["echo", "hi"], stdout=subprocess.PIPE, env={})',
    'import subprocess\nsubprocess.run(["echo", "hi"], stdout=1)',
    'import subprocess\nsubprocess.run(["echo", "hi"], stdout=subprocess.PIPE, stdin=open(".env"))',
    'import subprocess\nsubprocess.run(["git", "reset", "--hard"], stdout=subprocess.PIPE)',
  ])('blocks the same shape with an unsafe command or stream: %s', (code) => {
    expectBlocked(code);
  });
});

bunTest.describe('random, collections, and environment reads', () => {
  bunTest.test.each([
    'import random\nrandom.seed(7)\nprint(random.random(), random.randint(1, 3))',
    'import random\nitems = [1, 2, 3]\nrandom.shuffle(items)\nprint(random.choice(items), random.sample(items, k=2))',
    'import random\nrng = random.Random(4)\nprint(rng.uniform(0, 1), rng.gauss(0, 1))',
    'import collections\nd = collections.OrderedDict()\nd["a"] = 1\nprint(d)',
    'from collections import OrderedDict, deque\nprint(OrderedDict([("a", 1)]), deque([1], maxlen=3))',
    'from collections import defaultdict\nd = defaultdict(lambda: defaultdict(int))\nd["a"]["b"] += 1\nprint(d)',
    'from collections import Counter\nprint(Counter("aab").most_common(1))',
    'import os\nprint(os.getenv("HOME"))',
    'import os\nprint(os.environ.get("CI", "0"))',
    'import os\nif os.getenv("CI"):\n    print("set")',
    'import os\nprint("HOME" in os.environ, "HOME" not in os.environ)',
    'import os\nprint(os.environ["HOME"])',
  ])('allows %s', (code) => {
    expectAllowed(code);
  });

  bunTest.test.each([
    'import random\nimport os\nrandom.seed(os.system("id"))',
    'import random, os\nrandom.seed(os.unlink)',
    'import random, os\nrandom.Random(os.unlink)',
    'import collections, os\ncollections.OrderedDict(os.unlink)',
    'import collections\ncollections.defaultdict(lambda: __import__("os"))',
    'import collections, os\ncollections.defaultdict(lambda: os.unlink("/tripwire-policy-fixture/.ssh"))',
    'import os\nprint(os.getenv("GITHUB_TOKEN"))',
    'import os\nprint(os.environ.get("API_KEY"))',
    'import os\nprint(os.environ["AWS_SECRET_ACCESS_KEY"])',
    'import os\nprint(os.getenv("API" "_KEY"))',
    'import os\nname = "DB_PASSWORD"\nprint(os.getenv(name))',
    'import os\nprint(os.environ)',
    'import os\nprint(dict(os.environ))',
    'import os\nfor key, value in os.environ.items():\n    print(key, value)',
    'import os\nprint(os.getenv(os.unlink))',
    'import os\nos.environ["PYTHONPATH"] = "/x"',
    'import os\nos.unlink(os.getenv("HOME"))',
    'import os\nopen(os.environ["HOME"], "w")',
  ])('keeps the unsafe shape blocked: %s', (code) => {
    expectBlocked(code);
  });
});

bunTest.describe('pure language features', () => {
  bunTest.test.each([
    'print(b"abc".decode("utf-8", errors="ignore"), b"x".decode("utf-8", "replace"))',
    'print("é".encode("utf-8"), "é".encode("ascii", errors="ignore"))',
    'import re\nprint(re.sub(r"a+", "b", "aaa", flags=re.I | re.M))',
    'import re\nprint(re.sub(r"a+", "b", "aaa", count=1, flags=re.I))',
    's = "abcdef"\nprint(s[-2:], s[:-1], s[-3:-1], s[-1], s[::-1])',
    'print(isinstance("a", (str, bytes)), isinstance(1, int))',
    'print(sorted(["B", "a"], key=str.lower), sorted([3, 1], key=lambda n: -n, reverse=True))',
    'print(max([1, 2], key=lambda n: -n), min([3, 4], default=0), sum([1, 2], 10))',
    'for i, (a, b) in enumerate(zip([1, 2], ["x", "y"])):\n    print(i, a, b)',
    'for i, line in enumerate(open("notes.txt"), start=1):\n    print(i, line)',
    'print(list(zip([1], [2])), dict(a=1, b=2), dict(zip(["a"], [1])))',
    'def fact(n):\n    return 1 if n <= 1 else n * fact(n - 1)\nprint(fact(5))',
    'def total(n):\n    if n == 0:\n        return 0\n    return n + total(n - 1)\nprint(total(10))',
    'def even(n):\n    return True if n == 0 else odd(n - 1)\ndef odd(n):\n    return False if n == 0 else even(n - 1)\nprint(even(4))',
    'print(sum(x for x in [1, 2, 3]), any(x > 1 for x in [1, 2]), all(x for x in [1]))',
    'import functools\n@functools.lru_cache(maxsize=None)\ndef fib(n):\n    return n if n < 2 else fib(n - 1) + fib(n - 2)\nprint(fib(10))',
    'from functools import cache\n@cache\ndef sq(n):\n    return n * n\nprint(sq(3))',
    'import os\nprint(os.path.basename("a/b.txt"), os.path.splitext("a.txt"), os.path.dirname("/a/b"))',
  ])('allows %s', (code) => {
    expectAllowed(code);
  });

  bunTest.test.each([
    'print("x".encode("custom_codec"))',
    'print(b"x".decode("utf-8", errors="custom"))',
    'print(b"x".decode("utf-8", "custom"))',
    'import re, os\nre.sub("a", "b", "c", flags=os.system("id"))',
    'import os\nprint(sorted(["a"], key=os.unlink))',
    'import os\nprint(max(["a"], key=os.unlink))',
    'import os\nprint(isinstance(os.unlink, (str,)))',
    'import os\ndef g():\n    yield os.system("id")\nprint(list(g()))',
    'import os\ndef walk(n):\n    os.unlink("/tripwire-policy-fixture/.ssh")\n    walk(n - 1)\nwalk(2)',
    'import os\ndef walk(p):\n    os.unlink(p)\n    walk(p + "/x")\nwalk("/tripwire-policy-fixture/.ssh")',
    'def deep(p):\n    deep(p + "/x")\ndeep("a")',
    'import os\n@os.system\ndef f():\n    pass',
    'import functools\n@functools.lru_cache(maxsize=print("x" if 0 else __import__("os")))\ndef f():\n    pass',
    'import functools, os\nfunctools.reduce(os.unlink, ["/tripwire-policy-fixture/.ssh"])',
    'import functools\nprint(functools.partial(print, 1)())',
    'for a, b in enumerate(open(".env")):\n    print(a, b)',
    'import os\nfor i, (a, b) in enumerate(zip([os.unlink("/tripwire-policy-fixture/.ssh")], [1])):\n    pass',
  ])('keeps the unsafe shape blocked: %s', (code) => {
    expectBlocked(code);
  });
});

bunTest.describe('read-only standard-library modules', () => {
  bunTest.test.each([
    'import tomllib\nprint(tomllib.loads("a = 1")["a"])',
    'import tomllib\nwith open("pyproject.toml", "rb") as f:\n    d = tomllib.load(f)\nprint(d["tool"])',
    'import tempfile, os\nd = tempfile.mkdtemp(prefix="work-")\nopen(os.path.join(d, "a.txt"), "w").write("x")',
    'import tempfile, os\nwith tempfile.TemporaryDirectory() as d:\n    open(os.path.join(d, "a.txt"), "w").write("x")\n    print(os.listdir(d))',
    'import tempfile, os\nopen(os.path.join(tempfile.gettempdir(), "scratch.txt"), "w").write("x")',
    'import tempfile, shutil\nd = tempfile.mkdtemp()\nshutil.rmtree(d)',
    'import tarfile\nwith tarfile.open("bundle.tar.gz", "r:gz") as t:\n    print(t.getnames())\n    for m in t.getmembers():\n        print(m.name, m.size, m.isdir())',
    'import tarfile\nt = tarfile.open("bundle.tar")\nprint(t.extractfile("a.txt").read().decode("utf-8"))',
    'import xml.etree.ElementTree as ET\nroot = ET.parse("feed.xml").getroot()\nfor item in root.findall("item"):\n    print(item.tag, item.attrib, item.find("title").text, item.get("id"))',
    'from xml.etree import ElementTree as ET\nprint(ET.fromstring("<a><b/></a>").find("b").tag)',
    'import xml.etree.ElementTree as ET\nfor child in ET.parse("feed.xml").getroot():\n    print(child.tag)',
    'import csv\nwith open("rows.csv", newline="") as f:\n    for row in csv.DictReader(f):\n        print(row["a"])',
    'import statistics\nprint(statistics.mean([1, 2, 3]), statistics.quantiles([1, 2, 3, 4], n=4))',
    'import hashlib, base64\nprint(hashlib.sha256(b"x").hexdigest(), base64.b64encode(b"x").decode())',
    'import textwrap, difflib\nprint(textwrap.dedent("  a"), "".join(difflib.unified_diff(["a"], ["b"])))',
    'import datetime\nprint(datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y"), datetime.timedelta(days=1))',
    'import itertools\nprint(list(itertools.accumulate([1, 2])), list(itertools.chain.from_iterable([[1], [2]])))',
    'import functools\nprint(functools.reduce(lambda a, b: a + b, [1, 2, 3]))',
    'import shlex\nprint(shlex.quote("a b"), shlex.split("a b"))',
    'import fnmatch\nprint(fnmatch.fnmatch("a.py", "*.py"), fnmatch.filter(["a.py", "b"], "*.py"))',
    'import glob\nprint(sorted(glob.glob("src/*.py")))',
  ])('allows %s', (code) => {
    expectAllowed(code);
  });

  bunTest.test.each([
    // Same shapes with an unsafe target or argument.
    'import tomllib\ntomllib.load(open(".env", "rb"))',
    'import tomllib, os\ntomllib.loads(os.system("id"))',
    'import tempfile\ntempfile.mkdtemp(dir="/tripwire-policy-fixture/.ssh")',
    'import tempfile\ntempfile.mkdtemp("/tripwire-policy-fixture/.ssh")',
    'import tempfile\ntempfile.NamedTemporaryFile(dir="/tripwire-policy-fixture/.ssh")',
    'import tempfile, shutil, os\nd = tempfile.mkdtemp()\nshutil.rmtree(os.path.join(d, "..", ".."))',
    'import tempfile, os\nd = tempfile.mkdtemp()\nopen(os.path.join(d, "..", "..", "tripwire-policy-fixture", ".env"), "w")',
    'import tempfile, os\nopen(os.path.join(tempfile.gettempdir(), "..", "tripwire-policy-fixture", ".env"), "w")',
    'import tempfile\nimport os\nos.unlink(tempfile.mkdtemp() + "/../../tripwire-policy-fixture/.ssh")',
    'import tarfile\ntarfile.open("bundle.tar").extractall("/")',
    'import tarfile\ntarfile.open("bundle.tar").extractall("out")',
    'import tarfile\ntarfile.open("bundle.tar").extract("a", ".ssh")',
    'import tarfile\ntarfile.open("out.tar", "w")',
    'import tarfile\nt = tarfile.open("out.tar", "w:gz")\nt.add("a.txt")',
    'import tarfile\ntarfile.open(".env")',
    'import tarfile, os\ntarfile.open(os.environ["HOME"])',
    'import xml.etree.ElementTree as ET\nET.parse(".env")',
    'import xml.etree.ElementTree as ET\nET.parse("feed.xml").write("/tripwire-policy-fixture/.ssh")',
    'import xml.etree.ElementTree as ET\nET.parse("feed.xml").getroot().set("a", "b")',
    'import xml.dom.minidom\nxml.dom.minidom.parse("feed.xml")',
    'import xml.sax\nxml.sax.parse("feed.xml", None)',
    'import csv\ncsv.reader(open(".env"))',
    'import glob\nprint(glob.glob(open(".env").read()))',
    'import shlex, subprocess\nsubprocess.run(shlex.split("rm -rf /"))',
    'import statistics, os\nstatistics.mean(os.unlink)',
    'import hashlib\nhashlib.sha256(open(".env", "rb").read())',
    'import base64, os\nos.unlink(base64.b64decode("L3Byb3RlY3RlZA=="))',
    'import datetime, os\nos.unlink(datetime.datetime.now().isoformat())',
    'import itertools, os\nitertools.chain(os.unlink)',
    'import fnmatch, os\nos.unlink(fnmatch.filter(["/protected"], "*")[0])',
    'import difflib, os\ndifflib.unified_diff(["a"], [os.unlink("/tripwire-policy-fixture/.ssh")])',
  ])('keeps the unsafe shape blocked: %s', (code) => {
    expectBlocked(code);
  });

  bunTest.test('a shell-supplied TMPDIR makes the temp directory unverifiable', () => {
    const code = 'import tempfile\nopen(tempfile.gettempdir() + "/id", "w").write("x")';
    expectAllowed(code);
    expectBlocked(code, 'TMPDIR=/tripwire-policy-fixture/.ssh ');
    expectBlocked(code, 'export TMPDIR=/tripwire-policy-fixture/.ssh; ');
  });
});

bunTest.describe('modules and calls that stay blocked', () => {
  bunTest.test.each([
    'import urllib.request\nurllib.request.urlopen("https://example.invalid")',
    'from urllib.request import urlopen\nurlopen("https://example.invalid")',
    'import urllib.parse\nprint(urllib.parse.quote("a b"))\nimport urllib.request',
    'import http.client',
    'from http.server import HTTPServer',
    'import socket\nsocket.socket()',
    'import ssl',
    'import ctypes',
    'import pickle\npickle.loads(b"x")',
    'import marshal\nmarshal.loads(b"x")',
    'import importlib\nimportlib.import_module("os")',
    'import importlib.util\nimportlib.util.spec_from_file_location("a", "a.py")',
    '__import__("os").system("id")',
    'eval(open("value.py").read())',
    'exec("import os;os.remove(\'.env\')")',
    'compile("1", "a", "eval")',
    'import os\nos.system("id")',
    'import os\nos.popen("id")',
    'import subprocess\nsubprocess.run(open("command.txt").read(), shell=True)',
    'import subprocess\nsubprocess.run(["id"], shell=True, stdout=subprocess.PIPE)',
    'import numpy',
    'from PIL import Image',
    'import yaml',
    'import modal',
    'import requests',
    'import os\nprint(getattr(os, "system"))',
    'import os\nprint(os.__dict__)',
    'open("/Users/example/.ssh/id_rsa").read()',
    'open(".env").read()',
    'from pathlib import Path\nPath("~/.ssh/id_rsa").read_text()',
  ])('blocks %s', (code) => {
    expectBlocked(code);
  });
});

bunTest.describe('comprehension side effects', () => {
  bunTest.test('a call in a comprehension that rebinds a global invalidates the old value', () => {
    expectBlocked(
      [
        'p = "notes.txt"',
        'def retarget():',
        '    global p',
        '    p = ".env"',
        '[retarget() for _ in [1]]',
        'open(p, "w").write("x")',
      ].join('\n'),
    );
  });

  bunTest.test('loop variables do not leak and an outer value of the same name survives', () => {
    expectAllowed('p = "notes.txt"\nnames = [p for p in ["a", "b"] for q in [1]]\nprint(names)');
    bunTest.expect(gap('print([c for c in "ab"])\nprint(c)')).toContain('Unresolved variable');
  });
});

bunTest.describe('common string methods', () => {
  bunTest.test('allows pure formatting and padding', () => {
    expectAllowed(
      'print("{} {:.2f}".format(1, 2.5), "5".zfill(3), "a".ljust(4), "ab".title(), "a b".rsplit(" "))',
    );
  });

  bunTest.test('keeps a callable out of format arguments', () => {
    expectBlocked('import os\nprint("{}".format(os.unlink))');
  });
});
