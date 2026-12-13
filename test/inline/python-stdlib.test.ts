import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';
import { analyzeCode } from '../../src/lib/code/analyze';

// Every snippet is inert policy input: tests never run it. Values are synthetic.
const cwd = '/tripwire-policy-fixture';

const gap = (code: string): string | null => analyzeCode('python', code, [], cwd).gap;

const kind = (code: string): string =>
  decideBash(`python3 - <<'PY'\n${code}\nPY`, {}, { cwd }).kind;

bunTest.describe('pure standard-library modules', () => {
  bunTest.test.each([
    "import uuid; print(uuid.uuid5(uuid.NAMESPACE_URL, 'example'), uuid.uuid4().hex)",
    "import uuid; u = uuid.UUID('12345678123456781234567812345678'); print(u.hex, u.version)",
    'import uuid; print(uuid.uuid1(), uuid.uuid3(uuid.NAMESPACE_DNS, "example"))',
    'import time; print(time.mktime(time.gmtime()), time.strftime("%Y", time.localtime()))',
    'import time; t = time.perf_counter(); time.sleep(0); print(time.monotonic() - t)',
    'import re; print(re.subn("a", "b", "aa"), re.fullmatch("a+", "aa"), re.escape("a.b"))',
    'import re; p = re.compile("(a)(b)"); m = p.search("xab"); print(m.group(1), m.span(), m.groups())',
    'import re; print([m.group() for m in re.finditer("a", "aa")], re.sub("a", "b", "a", flags=re.I))',
    'import secrets; print(secrets.token_hex(4), secrets.token_urlsafe(8), secrets.token_bytes(2))',
    'import secrets; print(secrets.choice([1, 2]), secrets.randbelow(5))',
    'import io; s = io.StringIO(); s.write("a"); print(s.getvalue())',
    'import io; b = io.BytesIO(b"ab"); print(b.read(), b.tell())',
    'import io, csv; s = io.StringIO(); w = csv.writer(s); w.writerow([1, 2]); print(s.getvalue())',
    'import math; print(math.hypot(3, 4), math.atan2(1, 1), math.tau, math.isqrt(9))',
    'import statistics, itertools; print(statistics.mean([1, 2]), list(itertools.chain([1], [2])))',
    'import functools, operator; print(functools.reduce(operator.add, [1, 2]))',
    'import operator; print(sorted([(1, 2), (0, 5)], key=operator.itemgetter(1)))',
    'import collections; c = collections.Counter("abc"); print(c.most_common(1))',
    'import string, textwrap; print(string.ascii_letters, textwrap.dedent(" a"), string.Template("$a").substitute(a=1))',
    'import base64, binascii; print(base64.b64encode(b"a"), binascii.hexlify(b"a"), binascii.crc32(b"a"))',
    'import hashlib, hmac; print(hashlib.sha256(b"a").hexdigest(), hmac.new(b"k", b"m", hashlib.sha256).hexdigest())',
    'import hmac; print(hmac.compare_digest("a", "b"), hmac.digest(b"k", b"m", "sha256"))',
    'print(b"a".hex(), (1).bit_length())',
    'import struct; print(struct.pack("<I", 1), struct.unpack("<I", b"abcd"), struct.calcsize("<I"))',
    'import difflib, fnmatch, shlex; print(fnmatch.fnmatch("a", "*"), shlex.quote("a b"))',
    'import urllib.parse as u; print(u.urlparse("https://example.test/p?q=1").netloc, u.quote("a b"))',
    'import html, unicodedata; print(html.escape("<"), unicodedata.normalize("NFC", "a"))',
    'import decimal, fractions; d = decimal.Decimal("1.234"); print(d.quantize(decimal.Decimal("0.01"), rounding=decimal.ROUND_HALF_UP), fractions.Fraction(1, 3).numerator)',
    'import random; random.seed(1); print(random.random(), random.randint(1, 3))',
    'import datetime; print(datetime.datetime.now(datetime.timezone.utc).isoformat(), datetime.date.today())',
    'import enum, dataclasses, typing\nfrom typing import List, Optional\ndef f(a: List[int], b: Optional[str] = None):\n    return a\nprint(f([1]))',
  ])('accepts %s', (code) => {
    bunTest.expect(gap(code)).toBeNull();
  });

  bunTest.test('accepts the original false blocks end to end', () => {
    for (const code of [
      "import uuid; print(uuid.uuid5(uuid.NAMESPACE_URL,'x'))",
      'import time; print(time.mktime(time.gmtime()))',
      'import secrets; print(secrets.token_hex(4))',
    ]) {
      bunTest.expect(['allow', 'warn'], code).toContain(kind(code));
    }
  });

  bunTest.test.each([
    'import subprocess\nsubprocess.run(["echo", "a"], shell=True)',
    'import os; os.system("echo a")',
    'import os; os.popen("echo a")',
    'import socket',
    'import ctypes',
    'import importlib; importlib.import_module("os")',
    'import pickle; pickle.loads(b"a")',
    'import marshal',
    'eval("1", {})',
    'exec("1", {})',
    'compile("1", "x", "exec")',
    'import PIL',
    'from PIL import Image',
    'import urllib.request',
    'from urllib import request; request.urlopen("https://example.test")',
    'import http.client',
    'import http.server',
    'import io; io.open("a.txt")',
    'import io; io.FileIO("a.txt")',
    'import uuid; uuid.getnode()',
    'import secrets; secrets.SystemRandom()',
    'import time; time.tzset()',
    'import functools, os; functools.partial(os.system, "echo a")',
    'import hmac, os; hmac.new(b"k", b"m", os.system)',
    'import operator, os; operator.methodcaller("system", "echo a")(os)',
    'import re, os; re.sub("a", lambda m: os.system("echo a"), "a")',
    'import json, os\njson.loads("1")(os.system)',
    'import shelve',
    'import multiprocessing',
    'import threading',
    'import sqlite3',
    'import requests',
    'import numpy',
  ])('keeps this denied: %s', (code) => {
    bunTest.expect(kind(code), code).toBe('deny');
  });
});

bunTest.describe('call keyword arguments', () => {
  bunTest.test.each([
    'import json; print(json.dumps({"a": 1}, sort_keys=True, indent=2, separators=(",", ":"), ensure_ascii=False))',
    'print(b"a".decode("utf-8", errors="replace"), "a".encode(encoding="utf-8", errors="ignore"))',
    'print("a b".split(maxsplit=1), "{a}".format(a=1))',
    'import io; s = io.StringIO(newline=""); print(s.getvalue())',
  ])('accepts %s', (code) => {
    bunTest.expect(gap(code)).toBeNull();
  });

  bunTest.test.each([
    'import json; print(json.dumps({"a": 1}, default=print))',
    'import os; print("a b".split(sep=os.system))',
    'import io; io.StringIO(newline=print)',
    'import os; print(sorted([1], key=os.system))',
  ])('keeps a callable keyword denied: %s', (code) => {
    bunTest.expect(gap(code)).not.toBeNull();
  });
});

bunTest.describe('comments, del, generators, and computed dictionary keys', () => {
  bunTest.test.each([
    'x = [1,  # first\n  2]  # second\nprint(x)',
    'print(len([1, # c\n 2]), max(1, # c\n 2))',
    'x = 1\ndel x\nd = {"a": 1}\ndel d["a"]\nl = [1, 2]\ndel l[0]',
    'def g(n):\n    for i in range(n):\n        yield i\nprint(list(g(3)), sum(i for i in g(3)))',
    'def g():\n    yield from [1, 2]\nprint(list(g()))',
    'import sys\nk = sys.argv[1]\nd = {k: 1, 2: 3, "a": 4}\nprint(d)',
    'import json\nk = json.loads("{}").get("a", "x")\nprint({k: 1, "b": 2})',
  ])('accepts %s', (code) => {
    bunTest.expect(gap(code)).toBeNull();
  });

  bunTest.test.each([
    'import os\ndef g():\n    yield os.system("echo a")\nprint(list(g()))',
    'import os\nx = {os.system: 1}',
    'import os\nd = {"a": os.system}\ndel d["a"]\nprint(d)',
    'import os\ndel os.path',
    'import os\ndel os.environ["HOME"]',
    'import os\np = "/tripwire-policy-fixture/a"\ndel p\nos.unlink(p)',
    'import os\nk = os.listdir(".")[0]\nd = {k: "/tripwire-policy-fixture/.ssh"}\nos.unlink(d[k])',
  ])('keeps this denied: %s', (code) => {
    bunTest.expect(gap(code), code).not.toBeNull();
  });
});

bunTest.describe('field-only records', () => {
  bunTest.test.each([
    'import enum\nclass Color(enum.Enum):\n    RED = 1\n    GREEN = 2\nprint(Color.RED.value, Color(1).name)',
    'from typing import NamedTuple\nclass P(NamedTuple):\n    x: int\n    y: str = "a"\nprint(P(1).x)',
    'from dataclasses import dataclass, field\n@dataclass(frozen=True)\nclass P:\n    """Point."""\n    x: int\n    tags: list[str] = field(default_factory=list)\nprint(P(1).tags)',
  ])('accepts %s', (code) => {
    bunTest.expect(gap(code)).toBeNull();
  });

  bunTest.test.each([
    'from dataclasses import dataclass\n@dataclass\nclass P:\n    def run(self):\n        pass',
    'from dataclasses import dataclass\n@dataclass\nclass P:\n    x: int = open("a.txt")',
    'from dataclasses import dataclass\n@dataclass\nclass P(object):\n    x: int = 1',
    'from dataclasses import dataclass, field\n@dataclass\nclass P:\n    x: list = field(default_factory=print)',
    'import enum\nclass C(enum.Enum):\n    A = 1\n    def f(self):\n        pass',
    'import enum\nclass C(enum.Enum):\n    x: foo() = 1',
    'import os\nclass P(os.PathLike):\n    x = 1',
    'import os\n@os.system\nclass P:\n    x = 1',
  ])('keeps this denied: %s', (code) => {
    bunTest.expect(gap(code), code).not.toBeNull();
  });
});

bunTest.describe('evaluation budget', () => {
  bunTest.test('accepts an ordinary 1000-iteration loop with string and dictionary work', () => {
    const code = [
      'import json, re',
      'rows = []',
      'for i in range(1000):',
      '    rows.append({"id": i, "name": f"n{i}", "tags": [str(i), "x"]})',
      'out = {}',
      'for r in rows:',
      '    out[r["name"]] = len(r["tags"]) + r["id"] % 7',
      'words = []',
      'for i in range(1000):',
      '    words.append(re.sub(r"[aeiou]", "", "word%d" % i).upper().strip())',
      'print(json.dumps({"n": len(rows), "total": sum(out.values()), "w": len(set(words))}))',
    ].join('\n');

    bunTest.expect(gap(code)).toBeNull();
  });
});
