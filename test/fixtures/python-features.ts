// Inert policy inputs. Never pass these strings to a shell or language runtime.
interface PythonFeatureFixture {
  readonly name: string;
  readonly command: string;
  readonly allowed: boolean;
}

const heredoc = (source: string): string => `python3 - <<'PY'\n${source}\nPY`;

const pairs: readonly { readonly name: string; readonly allow: string; readonly block: string }[] =
  [
    {
      name: 'global rebinding in a file edit',
      allow:
        'def rep(a, b):\n    global s\n    s = s.replace(a, b)\ns = open("notes.txt").read()\nrep("old", "new")\nopen("notes.txt", "w").write(s)',
      block:
        'def retarget():\n    global t\n    t = ".env"\nt = "notes.txt"\nretarget()\nopen(t, "w").write("x")',
    },
    {
      name: 'adjacent string literals',
      allow: 'open("note" ".txt", "w").write("x")',
      block: 'open(".en" "v", "w").write("x")',
    },
    {
      name: 'nested comprehension generators',
      allow: 'print([a + b for a in ["x", "y"] for b in ["1", "2"]])',
      block:
        'import os\nprint([os.unlink(p) for a in ["x"] for p in ["/tripwire-policy-fixture/.ssh"]])',
    },
    {
      name: 'subprocess stream keywords',
      allow:
        'import subprocess\nsubprocess.run(["echo", "hi"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)',
      block:
        'import subprocess\nsubprocess.run(["echo", "hi"], stdout=open(".env", "w"), stderr=subprocess.PIPE)',
    },
    {
      name: 'environment reads',
      allow: 'import os\nprint(os.getenv("HOME"), os.environ.get("CI", "0"))',
      block: 'import os\nprint(os.getenv("GITHUB_TOKEN"))',
    },
    {
      name: 'self-recursion',
      allow: 'def fact(n):\n    return 1 if n <= 1 else n * fact(n - 1)\nprint(fact(5))',
      block:
        'import os\ndef walk(n):\n    os.unlink("/tripwire-policy-fixture/.ssh")\n    walk(n - 1)\nwalk(2)',
    },
    {
      name: 'temporary directory',
      allow:
        'import tempfile, os\nwith tempfile.TemporaryDirectory() as d:\n    open(os.path.join(d, "a.txt"), "w").write("x")',
      block:
        'import tempfile, shutil, os\nd = tempfile.mkdtemp()\nshutil.rmtree(os.path.join(d, "..", ".."))',
    },
    {
      name: 'tar listing',
      allow:
        'import tarfile\nwith tarfile.open("bundle.tar.gz", "r:gz") as t:\n    print(t.getnames())',
      block: 'import tarfile\ntarfile.open("bundle.tar").extractall("/")',
    },
    {
      name: 'XML parsing',
      allow:
        'import xml.etree.ElementTree as ET\nprint(ET.parse("feed.xml").getroot().find("title").text)',
      block: 'import xml.etree.ElementTree as ET\nET.parse(".env")',
    },
    {
      name: 'TOML reading',
      allow:
        'import tomllib\nwith open("pyproject.toml", "rb") as f:\n    print(tomllib.load(f)["tool"])',
      block: 'import tomllib\ntomllib.load(open(".env", "rb"))',
    },
  ];

const pythonFeatureFixtures: readonly PythonFeatureFixture[] = pairs.flatMap((pair) => [
  { name: `Python feature ${pair.name}: allow`, command: heredoc(pair.allow), allowed: true },
  { name: `Python feature ${pair.name}: block`, command: heredoc(pair.block), allowed: false },
]);

export { pythonFeatureFixtures };
