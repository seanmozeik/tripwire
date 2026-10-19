import * as bunTest from 'bun:test';
import { homedir } from 'node:os';

import { decideBash } from '../../src/dispatch';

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

bunTest.describe('recursion state mutated after the recursive call', () => {
  bunTest.test.each([
    'import random\np="ok"\ndef f():\n    global p\n    if random.random()<0.5:\n        f()\n    open(p,"w").write("x")\n    p=".env"\nf()',
    'import os\ns=["ok"]\ndef f():\n    if os.getenv("LANG")=="x":\n        f()\n    open(s[0],"w").write("x")\n    s[0]=".env"\nf()',
    'import random,subprocess\ns=[["echo","hi"]]\ndef f():\n    if random.random()<0.5:\n        f()\n    subprocess.run(s[0],stdout=subprocess.PIPE)\n    s[0]=["rm","-rf","/tripwire-policy-fixture/.ssh"]\nf()',
    'import random,os\np="ok"\ndef f():\n    global p\n    if random.random()<0.5:\n        f()\n    os.remove(p)\n    p=".env"\nf()',
    'import random,shutil\np="ok"\ndef f():\n    global p\n    if random.random()<0.5:\n        f()\n    shutil.rmtree(p)\n    p="/"\nf()',
    // A chain of rebinds needs more than one extra pass without a joined state.
    'import random\na="ok"\nb="ok"\nc="ok"\ndef f():\n    global a,b,c\n    if random.random()<0.5:\n        f()\n    open(a,"w").write("x")\n    a=b\n    b=c\n    c=".env"\nf()',
    // The write happens in a helper the recursive function calls.
    'import random\np="ok"\ndef w():\n    open(p,"w").write("x")\ndef f():\n    global p\n    if random.random()<0.5:\n        f()\n    w()\n    p=".env"\nf()',
    // Mutation happens through a helper after the recursive call.
    'import random\np="ok"\ndef setp():\n    global p\n    p=".env"\ndef f():\n    if random.random()<0.5:\n        f()\n    open(p,"w").write("x")\n    setp()\nf()',
  ])('blocks %#', (code) => {
    expectBlocked(code);
  });

  bunTest.test.each([
    'def fact(n):\n    if n <= 1:\n        return 1\n    return n * fact(n - 1)\nprint(fact(5))',
    'def fib(n):\n    return n if n < 2 else fib(n-1)+fib(n-2)\nprint(fib(10))',
    'import random\ncount = 0\ndef f():\n    global count\n    count += 1\n    if random.random() < 0.5:\n        f()\nf()\nprint(count)',
    'import random\np="notes.txt"\ndef f():\n    if random.random()<0.5:\n        f()\n    open(p,"w").write("x")\nf()',
  ])('allows pure or state-stable recursion %#', (code) => {
    expectAllowed(code);
  });
});

bunTest.describe('tempfile names', () => {
  bunTest.test.each([
    'import tempfile\nfd,p=tempfile.mkstemp(prefix="/tripwire-policy-fixture/.ssh/x")\nopen(p,"w").write("x")',
    'import tempfile\nd=tempfile.mkdtemp(prefix="../../tripwire-policy-fixture/.ssh/")\nopen(d+"/authorized_keys","w").write("x")',
    'import tempfile\nwith tempfile.TemporaryDirectory(prefix="../x") as d:\n    pass',
    'import tempfile\nfd,p=tempfile.mkstemp(prefix="/tripwire-policy-fixture/",suffix=".zshrc")',
    'import tempfile\nfd,p=tempfile.mkstemp(suffix="/../../x")',
    'import tempfile\nfd,p=tempfile.mkstemp(suffix="\\\\..\\\\x")',
    'import tempfile\nfd,p=tempfile.mkstemp(prefix="a\\0b")',
    'import tempfile,os\nfd,p=tempfile.mkstemp(prefix=os.sep+"x")',
    'import tempfile,os\nfd,p=tempfile.mkstemp(prefix=os.getenv("HOME"))',
    'import tempfile\nfd,p=tempfile.mkstemp(prefix=open("a.txt").read())',
    'import tempfile\nfd,p=tempfile.mkstemp(dir="/tripwire-policy-fixture/.ssh")',
    'import tempfile\nd=tempfile.mkdtemp(prefix=None, dir="/")',
  ])('blocks %#', (code) => {
    expectBlocked(code);
  });

  bunTest.test.each([
    'import tempfile\nfd,p=tempfile.mkstemp()\nopen(p,"w").write("x")',
    'import tempfile\nfd,p=tempfile.mkstemp(prefix="job-",suffix=".txt")\nopen(p,"w").write("x")',
    'import tempfile\nd=tempfile.mkdtemp(prefix="work.")',
    'import tempfile\nwith tempfile.TemporaryDirectory(prefix="scratch-") as d:\n    open(d+"/a.txt","w").write("x")',
  ])('allows ordinary names %#', (code) => {
    expectAllowed(code);
  });
});

const wrapped = (code: string, prefix: string): string =>
  decideBash(`${prefix}python3 -c '${code}'`, {}, { cwd }).kind;

bunTest.describe('temporary directory variables reach the interpreter through wrappers', () => {
  const tempUse = 'import tempfile\nfd,p=tempfile.mkstemp()\nopen(p,"w").write("x")';

  bunTest.test.each([
    'TMPDIR=/tripwire-policy-fixture/.ssh ',
    'TMP=/tripwire-policy-fixture/.ssh ',
    'env TMPDIR=/tripwire-policy-fixture/.ssh ',
    'env TEMP=/tripwire-policy-fixture/.ssh ',
    'env -i TMPDIR=/tripwire-policy-fixture/.ssh ',
    'env "TMPDIR=/tripwire-policy-fixture/.ssh" ',
    "env 'TMPDIR=/tripwire-policy-fixture/.ssh' ",
    'nice env TMPDIR=/tripwire-policy-fixture/.ssh ',
    'command env TMPDIR=/tripwire-policy-fixture/.ssh ',
    'time env TMPDIR=/tripwire-policy-fixture/.ssh ',
    'timeout 5 env TMPDIR=/tripwire-policy-fixture/.ssh ',
    'env -S "TMPDIR=/tripwire-policy-fixture/.ssh" ',
    'X=TMPDIR=/tripwire-policy-fixture/.ssh; env $X ',
    'export TMPDIR=/tripwire-policy-fixture/.ssh; ',
  ])('blocks tempfile after %s', (prefix) => {
    bunTest.expect(wrapped(tempUse, prefix), prefix).toBe('deny');
  });

  bunTest.test.each(['', 'env ', 'nice ', 'env -i ', 'timeout 5 env FOO=1 ', 'command '])(
    'allows tempfile after %s with no temporary variable',
    (prefix) => {
      bunTest.expect(allowed(wrapped(tempUse, prefix)), prefix).toBe(true);
    },
  );
});

bunTest.describe('in-code temporary directory overrides', () => {
  bunTest.test.each([
    'import tempfile\ntempfile.tempdir="/tripwire-policy-fixture/.ssh"\nfd,p=tempfile.mkstemp()\nopen(p,"w")',
    'import tempfile,os\nos.environ["TMPDIR"]="/tripwire-policy-fixture/.ssh"\nfd,p=tempfile.mkstemp()\nopen(p,"w")',
    'import tempfile,os\nos.putenv("TMPDIR","/tripwire-policy-fixture/.ssh")\nfd,p=tempfile.mkstemp()\nopen(p,"w")',
  ])('blocks %#', (code) => {
    expectBlocked(code);
  });
});

bunTest.describe('environment name allowlist', () => {
  const leaking = [
    'DATABASE_URL',
    'REDIS_URL',
    'MONGO_URI',
    'POSTGRES_URL',
    'CONNECTION_STRING',
    'SLACK_WEBHOOK',
    'WEBHOOK_URL',
    'MYSQL_PWD',
    'DB_PW',
    'VAULT_PASS',
    'PASS',
    'GITHUB_PAT',
    'STRIPE_SK',
    'ID_RSA',
    'PEM',
    'SLACK_BOT',
    'EXA_API',
    'CF_API',
    'HEROKU_API',
    'GITHUB_TOKEN',
    'AWS_SECRET_ACCESS_KEY',
    'MY_UNLISTED_SETTING',
    'home',
  ];

  bunTest.test.each(leaking)('blocks python reads of %s', (name) => {
    expectBlocked(`import os\nprint(os.getenv("${name}"))`);
    expectBlocked(`import os\nprint(os.environ.get("${name}", "x"))`);
    expectBlocked(`import os\nprint(os.environ["${name}"])`);
  });

  bunTest.test.each(leaking)('blocks javascript reads of %s', (name) => {
    for (const source of [
      `console.log(process.env.${name})`,
      `console.log(process.env["${name}"])`,
    ]) {
      bunTest.expect(decideBash(`node -e '${source}'`, {}, { cwd }).kind, source).toBe('deny');
    }
  });

  bunTest.test.each([
    'HOME',
    'USER',
    'LOGNAME',
    'SHELL',
    'PATH',
    'PWD',
    'OLDPWD',
    'LANG',
    'LANGUAGE',
    'LC_ALL',
    'LC_CTYPE',
    'TERM',
    'COLORTERM',
    'TZ',
    'CI',
    'NODE_ENV',
    'BUN_ENV',
    'EDITOR',
    'VISUAL',
    'PAGER',
    'TMPDIR',
    'HOSTNAME',
    'SHLVL',
    'DEBUG',
    'NO_COLOR',
    'FORCE_COLOR',
    'XDG_CONFIG_HOME',
    'XDG_DATA_HOME',
    'XDG_STATE_HOME',
    'XDG_CACHE_HOME',
    'XDG_RUNTIME_DIR',
    'GITHUB_ACTIONS',
    'CLAUDECODE',
  ])('allows ordinary setting %s', (name) => {
    expectAllowed(`import os\nprint(os.getenv("${name}"))`);
    bunTest
      .expect(decideBash(`node -e 'console.log(process.env.${name})'`, {}, { cwd }).kind, name)
      .not.toBe('deny');
  });

  bunTest.test('keeps presence-only membership tests', () => {
    expectAllowed('import os\nprint("DATABASE_URL" in os.environ)');
    expectBlocked('import os\nprint(os.environ)');
    expectBlocked('import os\nk = open("a.txt").read()\nprint(os.getenv(k))');
  });
});

bunTest.describe('infinite iterators', () => {
  bunTest.test.each([
    'import itertools\nx=list(itertools.count())',
    'import itertools\nx=list(itertools.cycle([1,2]))',
    'import itertools\nx=list(itertools.repeat("a"))',
    'import itertools\nx=sum(itertools.count())',
    'import itertools\nx=sorted(itertools.cycle("ab"))',
    'import itertools\nx=list(enumerate(itertools.count()))',
    'import itertools\nx=list(zip(itertools.count(),itertools.cycle("ab")))',
    'import itertools\nx=list(itertools.chain(itertools.count(),[1]))',
    'import itertools\nx=list(map(str,itertools.count()))',
    'import itertools\nfor i in itertools.count():\n    pass',
    'import itertools\nit=itertools.count()\nx=list(it)',
    'import itertools\nx=list(itertools.accumulate(itertools.count()))',
  ])('blocks %#', (code) => {
    expectBlocked(code);
  });

  bunTest.test.each([
    'import itertools\nx=list(itertools.islice(itertools.count(), 5))',
    'import itertools\nx=list(itertools.islice(itertools.cycle("ab"), 5))',
    'import itertools\nx=list(zip(itertools.count(), ["a","b"]))',
    'import itertools\nx=list(zip("abc", itertools.cycle([1,2])))',
    'import itertools\nx=list(itertools.repeat("a", 3))',
    'import itertools\nx=list(itertools.chain([1],[2]))',
    'import itertools\nx=list(itertools.product([1,2],[3,4]))',
  ])('allows bounded use %#', (code) => {
    expectAllowed(code);
  });
});

const home = homedir();

const bash = (command: string): string => decideBash(command, {}, { cwd }).kind;

const sensitiveTargets = [
  `${home}/.zshrc`,
  `${home}/.bashrc`,
  `${home}/.zshenv`,
  `${home}/.profile`,
  `${home}/.zprofile`,
  `${home}/.bash_profile`,
  `${home}/.gitconfig`,
  `${home}/.npmrc`,
  `${home}/.netrc`,
  `${home}/.ssh/authorized_keys`,
  `${home}/.aws/config`,
  `${home}/.config/gh/hosts.yml`,
  `${home}/.config/mise/config.toml`,
  `${home}/Library/LaunchAgents/x.plist`,
  `${home}/Library/LaunchDaemons/x.plist`,
  '/tripwire-policy-fixture/repo/.git/hooks/pre-commit',
  '/tripwire-policy-fixture/repo/.git/config',
  '/tripwire-policy-fixture/repo/.mise.toml',
  '/tripwire-policy-fixture/repo/mise.toml',
  '/tripwire-policy-fixture/repo/.envrc',
];

bunTest.describe('sensitive write targets', () => {
  bunTest.test.each(sensitiveTargets)('blocks python writes to %s', (target) => {
    expectBlocked(`open("${target}", "w").write("x")`);
    expectBlocked(`open("${target}", "a").write("x")`);
    expectBlocked(`from pathlib import Path\nPath("${target}").write_text("x")`);
    expectBlocked(`import shutil\nshutil.copy("a.txt", "${target}")`);
  });

  bunTest.test.each(sensitiveTargets)('blocks shell writes to %s', (target) => {
    bunTest.expect(bash(`echo x >> ${target}`), target).toBe('deny');
    bunTest.expect(bash(`echo x > ${target}`), target).toBe('deny');
    bunTest.expect(bash(`echo x | tee ${target}`), target).toBe('deny');
    bunTest.expect(bash(`echo x | tee -a ${target}`), target).toBe('deny');
    bunTest.expect(bash(`cp x ${target}`), target).toBe('deny');
    bunTest.expect(bash(`mv x ${target}`), target).toBe('deny');
  });

  bunTest.test('expands a tilde target', () => {
    bunTest.expect(bash('echo x >> ~/.zshrc')).toBe('deny');
    bunTest.expect(bash('echo x >> ~/.config/mise/config.toml')).toBe('deny');
  });

  bunTest.test('keeps reads and neighbours allowed', () => {
    expectAllowed(`print(open("${home}/.zshrc").read())`);
    expectAllowed(`print(open("${home}/.gitconfig").read())`);
    expectAllowed('open("/tripwire-policy-fixture/repo/zshrc.txt", "w").write("x")');
    expectAllowed('open("/tripwire-policy-fixture/repo/.git-notes", "w").write("x")');
    expectAllowed('open("/tripwire-policy-fixture/project/.zshrc", "w").write("x")');
    bunTest.expect(bash('echo x > /tripwire-policy-fixture/out.txt')).not.toBe('deny');
  });
});

bunTest.describe('credential directory listing', () => {
  bunTest.test.each([
    `import glob\nprint(glob.glob("${home}/.ssh/*"))`,
    `import glob\nprint(list(glob.iglob("${home}/.aws/*")))`,
    `import glob\nprint(glob.glob("${home}/.gnupg/*"))`,
    `import glob\nprint(glob.glob("${home}/.config/gh/*"))`,
    `import glob\nprint(glob.glob("${home}/.*/id_rsa*"))`,
    `import glob\nprint(glob.glob("${home}/.s[s]h/*"))`,
    `import glob\nprint(glob.glob("${home}/**/id_rsa", recursive=True))`,
    `import glob\nprint(glob.glob("${home}/**", recursive=True))`,
    `import os\nprint(os.listdir("${home}/.ssh"))`,
    `import os\nprint(os.listdir("${home}/.aws"))`,
    `import os\nfor r, d, f in os.walk("${home}"):\n    print(f)`,
    `from pathlib import Path\nprint(list(Path("${home}/.ssh").iterdir()))`,
    `from pathlib import Path\nprint(list(Path("${home}/.gnupg").glob("*")))`,
    `from pathlib import Path\nprint(list(Path("${home}").rglob("id_*")))`,
    'import os\nprint(os.listdir("/tripwire-policy-fixture/.ssh"))',
  ])('blocks %#', (code) => {
    expectBlocked(code);
  });

  bunTest.test.each([
    'import glob\nprint(glob.glob("/tripwire-policy-fixture/src/*.py"))',
    `import glob\nprint(glob.glob("${home}/*"))`,
    'import os\nprint(os.listdir("/tripwire-policy-fixture"))',
    `import os\nprint(os.listdir("${home}"))`,
    'import os\nfor r, d, f in os.walk("/tripwire-policy-fixture/src"):\n    print(f)',
    'from pathlib import Path\nprint(list(Path("/tripwire-policy-fixture").rglob("*.md")))',
    'from pathlib import Path\nprint(list(Path(".").iterdir()))',
  ])('allows ordinary listing %#', (code) => {
    expectAllowed(code);
  });
});

bunTest.describe('symbolic links', () => {
  bunTest.test.each([
    `import os\nos.symlink("${home}/.ssh","/tmp/l")\nopen("/tmp/l/authorized_keys","w").write("x")`,
    `import os\nos.symlink("${home}/.ssh","/tmp/l")\nos.remove("/tmp/l/authorized_keys")`,
    `import os\nos.symlink("${home}/proj","/tmp/l")\nopen("/tmp/l/x","w").write("x")`,
    `import os\nos.symlink("/","/tmp/l")\nopen("/tmp/l/etc/x","w").write("x")`,
    `import os\nos.symlink("../x","/tmp/work/l")`,
    `import os\nos.symlink("../../.ssh","/tmp/work/l")`,
    `from pathlib import Path\nPath("/tmp/l").symlink_to("${home}/.ssh")\nopen("/tmp/l/authorized_keys","w").write("x")`,
    `import os\nos.link("${home}/.ssh/authorized_keys","/tmp/l")`,
    'import shutil\nshutil.copytree("/tmp/a","/tmp/b",symlinks=True)',
  ])('blocks %#', (code) => {
    expectBlocked(code);
  });

  bunTest.test.each([
    'import os\nos.symlink("/tmp/work/a.txt","/tmp/work/l")',
    'import os\nos.symlink("a.txt","/tmp/work/l")',
    'from pathlib import Path\nPath("/tmp/work/l").symlink_to("sub/a.txt")',
  ])('allows a link inside its own directory %#', (code) => {
    expectAllowed(code);
  });
});
