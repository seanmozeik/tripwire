import { data, requireData, text } from './data';
import { isBenignEnvironmentName } from './environment-names';
import { opaqueView, containersOf } from './evaluation/references';
import { infiniteCall } from './infinite';
import { moduleBuiltin } from './interpreter/modules';
import { indexedSequence, zippedSequence } from './literal-data';
import { pythonDataMethod } from './python/data-api';
import { setCandidates } from './python/sets';
import { failInspection } from './syntax';
import { transpiler, transpile } from './transpiler';
import type { Value } from './types';
import { invalidateContainer, guardIteration } from './values';

const hashConstructor =
  /^hashlib\.(?:md5|sha1|sha224|sha256|sha384|sha512|sha3_224|sha3_256|sha3_384|sha3_512|shake_128|shake_256|blake2b|blake2s|new)$/u;

const builtinExceptions: ReadonlySet<string> = new Set([
  'BaseException',
  'BaseExceptionGroup',
  'Exception',
  'ExceptionGroup',
  'ArithmeticError',
  'AssertionError',
  'AttributeError',
  'BufferError',
  'EOFError',
  'ImportError',
  'ModuleNotFoundError',
  'LookupError',
  'IndexError',
  'KeyError',
  'MemoryError',
  'NameError',
  'UnboundLocalError',
  'OSError',
  'BlockingIOError',
  'ChildProcessError',
  'ConnectionError',
  'BrokenPipeError',
  'ConnectionAbortedError',
  'ConnectionRefusedError',
  'ConnectionResetError',
  'FileExistsError',
  'FileNotFoundError',
  'InterruptedError',
  'IsADirectoryError',
  'NotADirectoryError',
  'PermissionError',
  'ProcessLookupError',
  'TimeoutError',
  'ReferenceError',
  'RuntimeError',
  'NotImplementedError',
  'RecursionError',
  'StopIteration',
  'StopAsyncIteration',
  'SyntaxError',
  'IndentationError',
  'TabError',
  'SystemError',
  'TypeError',
  'ValueError',
  'UnicodeError',
  'UnicodeDecodeError',
  'UnicodeEncodeError',
  'UnicodeTranslateError',
  'ZeroDivisionError',
  'FloatingPointError',
  'OverflowError',
  'SystemExit',
  'KeyboardInterrupt',
  'GeneratorExit',
  'Warning',
  'UserWarning',
  'DeprecationWarning',
  'PendingDeprecationWarning',
  'SyntaxWarning',
  'RuntimeWarning',
  'FutureWarning',
  'ImportWarning',
  'UnicodeWarning',
  'BytesWarning',
  'ResourceWarning',
  'EncodingWarning',
  'EnvironmentError',
  'IOError',
  'Error',
  'RangeError',
  'EvalError',
  'URIError',
  'AggregateError',
]);

const TEMP_DIRECTORY = '/tmp/tripwire-synthetic-temp';

const isBuiltinException = (value: Value): boolean =>
  value.kind === 'symbol'
    ? builtinExceptions.has(value.name)
    : value.kind === 'list' && value.opaque !== true && value.items.every(isBuiltinException);

// Each entry is a callable contract. Import permission never authorizes a module's members.
const pureMembers = {
  uuid: ['uuid1', 'uuid3', 'uuid4', 'uuid5', 'UUID'],
  secrets: [
    'token_hex',
    'token_urlsafe',
    'token_bytes',
    'choice',
    'randbelow',
    'randbits',
    'compare_digest',
  ],
  operator: [
    'add',
    'sub',
    'mul',
    'truediv',
    'floordiv',
    'mod',
    'pow',
    'matmul',
    'neg',
    'pos',
    'abs',
    'not_',
    'truth',
    'eq',
    'ne',
    'lt',
    'le',
    'gt',
    'ge',
    'and_',
    'or_',
    'xor',
    'inv',
    'invert',
    'lshift',
    'rshift',
    'concat',
    'contains',
    'countOf',
    'indexOf',
    'getitem',
    'index',
    'is_',
    'is_not',
    'length_hint',
  ],
  functools: ['total_ordering'],
  struct: ['pack', 'unpack', 'calcsize', 'unpack_from', 'iter_unpack', 'Struct'],
  binascii: [
    'hexlify',
    'unhexlify',
    'b2a_hex',
    'a2b_hex',
    'b2a_base64',
    'a2b_base64',
    'b2a_uu',
    'a2b_uu',
    'crc32',
    'crc_hqx',
  ],
  hmac: ['digest', 'compare_digest'],
  hashlib: ['pbkdf2_hmac', 'scrypt'],
  unicodedata: [
    'normalize',
    'is_normalized',
    'category',
    'name',
    'lookup',
    'numeric',
    'decimal',
    'digit',
    'east_asian_width',
    'bidirectional',
    'combining',
    'mirrored',
    'decomposition',
  ],
  decimal: ['Decimal', 'getcontext'],
  fractions: ['Fraction'],
  string: ['capwords', 'Template'],
  dataclasses: ['asdict', 'astuple', 'fields', 'field', 'is_dataclass', 'replace'],
  enum: ['auto', 'unique'],
  typing: ['cast', 'get_args', 'get_origin', 'TypeVar', 'NewType'],
  plistlib: ['loads', 'dumps'],
  util: ['isDeepStrictEqual'],
  'Bun.TOML': ['parse'],
  inspect: ['cleandoc'],
  os: [
    'tmpdir',
    'homedir',
    'platform',
    'arch',
    'close',
    'urandom',
    'getpid',
    'cpu_count',
    'fspath',
    'fsencode',
    'fsdecode',
  ],
  stat: [
    'filemode',
    'S_ISDIR',
    'S_ISREG',
    'S_ISLNK',
    'S_ISCHR',
    'S_ISBLK',
    'S_ISFIFO',
    'S_ISSOCK',
    'S_IMODE',
    'S_IFMT',
  ],
  tomllib: ['loads'],
  'os.path': [
    'basename',
    'dirname',
    'splitext',
    'split',
    'normpath',
    'isabs',
    'commonpath',
    'commonprefix',
  ],
  fnmatch: ['fnmatch', 'fnmatchcase', 'filter', 'translate'],
  glob: ['escape', 'has_magic'],
  str: [
    'lower',
    'upper',
    'strip',
    'lstrip',
    'rstrip',
    'casefold',
    'title',
    'capitalize',
    'isdigit',
    'isalpha',
    'isalnum',
    'isspace',
    'startswith',
    'endswith',
    'join',
    'split',
    'format',
  ],
  path: ['dirname', 'basename', 'extname'],
  math: [
    'ceil',
    'asin',
    'acos',
    'atan',
    'atan2',
    'sinh',
    'cosh',
    'tanh',
    'asinh',
    'acosh',
    'atanh',
    'hypot',
    'dist',
    'copysign',
    'fmod',
    'frexp',
    'ldexp',
    'modf',
    'isinf',
    'isqrt',
    'comb',
    'perm',
    'expm1',
    'log1p',
    'erf',
    'erfc',
    'gamma',
    'lgamma',
    'remainder',
    'nextafter',
    'ulp',
    'cbrt',
    'exp2',
    'sumprod',
    'floor',
    'trunc',
    'sqrt',
    'isfinite',
    'isnan',
    'isclose',
    'fabs',
    'factorial',
    'gcd',
    'lcm',
    'log',
    'log2',
    'log10',
    'exp',
    'pow',
    'sin',
    'cos',
    'tan',
    'degrees',
    'radians',
    'fsum',
    'prod',
  ],
  time: [
    'time',
    'mktime',
    'asctime',
    'time_ns',
    'monotonic_ns',
    'perf_counter_ns',
    'process_time_ns',
    'thread_time',
    'monotonic',
    'perf_counter',
    'process_time',
    'sleep',
    'gmtime',
    'localtime',
    'strftime',
    'strptime',
    'ctime',
  ],
  platform: ['system', 'machine', 'python_version', 'python_implementation'],
  datetime: ['date', 'datetime', 'timedelta', 'timezone', 'time'],
  'datetime.datetime': [
    'now',
    'today',
    'fromordinal',
    'utcnow',
    'fromtimestamp',
    'utcfromtimestamp',
    'fromisoformat',
    'strptime',
    'combine',
  ],
  'datetime.date': ['today', 'fromtimestamp', 'fromisoformat', 'fromordinal'],
  re: ['search', 'match', 'fullmatch', 'findall', 'finditer', 'split', 'escape', 'subn', 'purge'],
  statistics: [
    'mean',
    'fmean',
    'median',
    'median_low',
    'median_high',
    'median_grouped',
    'mode',
    'multimode',
    'stdev',
    'pstdev',
    'variance',
    'pvariance',
    'harmonic_mean',
    'geometric_mean',
    'quantiles',
    'correlation',
    'covariance',
    'linear_regression',
  ],
  textwrap: ['dedent', 'indent', 'fill', 'wrap', 'shorten'],
  shlex: ['split', 'quote', 'join'],
  base64: [
    'b64encode',
    'b64decode',
    'urlsafe_b64encode',
    'urlsafe_b64decode',
    'standard_b64encode',
    'standard_b64decode',
    'b16encode',
    'b16decode',
    'b32encode',
    'b32decode',
    'b85encode',
    'b85decode',
    'encodebytes',
    'decodebytes',
    'a85encode',
    'a85decode',
    'b32hexencode',
    'b32hexdecode',
  ],
  'urllib.parse': [
    'urlparse',
    'urlsplit',
    'urlunparse',
    'urlunsplit',
    'urljoin',
    'quote',
    'unquote',
    'quote_plus',
    'unquote_plus',
    'urlencode',
    'parse_qs',
    'parse_qsl',
    'urldefrag',
    'quote_from_bytes',
    'unquote_to_bytes',
  ],
  html: ['escape', 'unescape'],
  random: [
    'random',
    'randint',
    'randrange',
    'choice',
    'choices',
    'sample',
    'uniform',
    'getrandbits',
    'seed',
    'gauss',
    'normalvariate',
    'lognormvariate',
    'expovariate',
    'triangular',
    'betavariate',
    'randbytes',
    'binomialvariate',
    'gammavariate',
    'vonmisesvariate',
    'paretovariate',
    'weibullvariate',
  ],
  itertools: [
    'chain',
    'islice',
    'repeat',
    'product',
    'permutations',
    'combinations',
    'combinations_with_replacement',
    'zip_longest',
    'accumulate',
    'count',
    'cycle',
    'pairwise',
    'batched',
    'compress',
    'tee',
    'chain.from_iterable',
    'groupby',
    'filterfalse',
    'takewhile',
    'dropwhile',
    'starmap',
  ],
  Math: [
    'abs',
    'ceil',
    'floor',
    'round',
    'trunc',
    'sqrt',
    'pow',
    'min',
    'max',
    'log',
    'log2',
    'log10',
    'exp',
    'sign',
    'sin',
    'cos',
    'tan',
    'random',
    'hypot',
  ],
  Number: ['isFinite', 'isInteger', 'isNaN', 'isSafeInteger', 'parseFloat', 'parseInt'],
  String: ['fromCharCode', 'fromCodePoint', 'raw'],
  Object: ['keys', 'values', 'entries', 'fromEntries', 'hasOwn'],
  Array: ['isArray', 'of'],
  Date: ['now', 'parse', 'UTC'],
  Buffer: ['from', 'alloc', 'byteLength', 'concat', 'isBuffer'],
  assert: [
    'ok',
    'equal',
    'notEqual',
    'deepEqual',
    'notDeepEqual',
    'strictEqual',
    'notStrictEqual',
    'deepStrictEqual',
    'notDeepStrictEqual',
    'match',
    'doesNotMatch',
    'fail',
    'ifError',
  ],
  buffer: ['atob', 'btoa', 'isUtf8', 'isAscii'],
  module: ['isBuiltin', 'stripTypeScriptTypes'],
  process: [
    'memoryUsage',
    'memoryUsage.rss',
    'cpuUsage',
    'threadCpuUsage',
    'resourceUsage',
    'uptime',
    'hrtime',
    'hrtime.bigint',
    'constrainedMemory',
    'availableMemory',
  ],
  querystring: ['escape', 'unescape', 'parse', 'stringify', 'encode', 'decode'],
  url: ['domainToASCII', 'domainToUnicode', 'format', 'parse', 'resolve', 'urlToHttpOptions'],
};

const pureCalls = new Set(
  Object.entries(pureMembers).flatMap(([module, members]) =>
    members.map((member) => `${module}.${member}`),
  ),
);

const constructors = new Set([
  'Headers',
  'TextDecoder',
  'TextEncoder',
  'Date',
  'Set',
  'Map',
  'RegExp',
  'URL',
  'URLSearchParams',
  'Array',
]);

const conversions = new Set([
  'assert',
  'dict.fromkeys',
  'BigInt',
  'BigInt.asIntN',
  'BigInt.asUintN',
  'String',
  'Number',
  'Boolean',
  'parseInt',
  'parseFloat',
  'isNaN',
  'isFinite',
  'dict',
  'set',
  'tuple',
  'enumerate',
  'zip',
  'range',
  'repr',
  'iter',
  'next',
  'reversed',
  'oct',
  'hex',
  'bytes',
  'bytearray',
  'frozenset',
  'ord',
  'chr',
  'divmod',
  'pow',
  'format',
  'bin',
  'ascii',
  'collections.OrderedDict',
  'collections.deque',
]);

const INSTANCE_CHECK_TYPES = new Set([
  'ast.AST',
  'ast.FunctionDef',
  'ast.AsyncFunctionDef',
  'ast.ClassDef',
  'ast.Module',
  'ast.Import',
  'ast.ImportFrom',
  'ast.Name',
  'ast.Attribute',
  'ast.Call',
  'ast.Str',
  'ast.Constant',
  'ast.Assign',
  'ast.AnnAssign',
  'ast.Lambda',
  'ast.Return',
  'ast.Dict',
  'ast.List',
  'ast.Tuple',
  'dict',
  'list',
  'str',
  'int',
  'float',
  'tuple',
  'set',
  'bool',
  'bytes',
]);

const introspectionCall = (name: string, args: readonly Value[]): Value | null => {
  if (name === 'pathlib.Path.cwd') {
    if (args.length !== 0) {
      return failInspection('Unexpected path constructor arguments.');
    }

    return { kind: 'opaque-path' };
  }

  if (name === 'importlib.util.find_spec') {
    const [module] = args;

    if (
      args.length !== 1 ||
      module?.kind !== 'string' ||
      !/^[a-zA-Z][a-zA-Z0-9_]*$/u.test(module.value)
    ) {
      return failInspection(
        'Dotted or runtime module discovery can execute parent-package imports.',
      );
    }

    return data;
  }

  if (name === 'isinstance') {
    const [value, target] = args;
    const targets = target?.kind === 'list' && target.opaque !== true ? target.items : [target];

    if (
      args.length !== 2 ||
      value === undefined ||
      !targets.every((item) => item?.kind === 'symbol' && INSTANCE_CHECK_TYPES.has(item.name))
    ) {
      return null;
    }

    requireData([value]);

    return data;
  }

  return null;
};

// Names whose keyword arguments are plain data: they cannot reach a path, callback, or process.
const isPureCall = (name: string): boolean =>
  pureCalls.has(name) || conversions.has(name) || builtinExceptions.has(name);

// Only names on the shared allowlist are read. A computed name or any other name could print
// a secret, so neither is inspected.
const environmentName = (name: Value | undefined): void => {
  if (name?.kind === 'string-set') {
    for (const value of name.values) {
      environmentName({ kind: 'string', value });
    }

    return;
  }

  if (name?.kind !== 'string') {
    return failInspection('Environment reads need a literal variable name.');
  }

  if (!isBenignEnvironmentName(name.value)) {
    return failInspection(
      `Environment variable ${JSON.stringify(name.value)} is not on the list of ordinary settings; its value is not inspected.`,
    );
  }
};

const environmentRead = (args: readonly Value[]): Value => {
  const [name, fallback] = args;

  if (args.length < 1 || args.length > 2) {
    return failInspection('Environment reads need a variable name and an optional default.');
  }

  environmentName(name);
  requireData(fallback === undefined ? [] : [fallback]);

  return text;
};

// Objects built from the stdlib that stay inside the process: memory buffers, digests, and
// functions over inert data.
const moduleObjectCall = (name: string, args: readonly Value[]): Value | null => {
  // In-memory buffers only. io.open and io.FileIO stay uninspected.
  if (name === 'io.StringIO' || name === 'io.BytesIO') {
    requireData(args);

    return { kind: 'builtin', name: 'io-buffer' };
  }

  // These build a function over inert data. Calling it can only pass inert data and return it.
  if (name === 'functools.cmp_to_key') {
    requireData(args);

    return { kind: 'builtin', name: 'pure-callable' };
  }

  if (name === 'hmac.new') {
    const [key, message, digest] = args;
    requireData([key ?? data, message ?? data]);

    // The digest is a name, a hashlib constructor, or absent.
    if (
      args.length < 1 ||
      args.length > 3 ||
      (digest !== undefined &&
        digest.kind !== 'string' &&
        !(digest.kind === 'symbol' && hashConstructor.test(digest.name)))
    ) {
      return failInspection('hmac.new needs a key, a message, and a named digest.');
    }

    return { kind: 'hash' };
  }

  return null;
};

// Constructors and helpers whose results are inert objects or data.
const objectCall = (name: string, args: readonly Value[]): Value | null => {
  if (name === 'os.getenv' || name === 'os.environ.get') {
    return environmentRead(args);
  }

  if (name === 'type') {
    requireData(args);

    return { kind: 'builtin', name: 'python-type' };
  }

  const module = moduleObjectCall(name, args);

  if (module !== null) {
    return module;
  }

  if (name === 're.compile') {
    requireData(args);

    return {
      kind: 'builtin',
      name: args[0]?.kind === 'bytes' ? 'python-bytes-regex' : 'python-regex',
    };
  }

  if (name === 'random.Random' || name === 'random.SystemRandom') {
    requireData(args);

    return { kind: 'builtin', name: 'Random' };
  }

  if (name === 'random.shuffle') {
    const [target] = args;
    requireData(args);

    if (target !== undefined) {
      invalidateContainer(target);
    }

    return data;
  }

  if (name === 'difflib.SequenceMatcher') {
    requireData(args);

    return { kind: 'builtin', name: 'sequence-matcher' };
  }

  if (name === 'json.JSONDecoder' && args.length === 0) {
    return { kind: 'builtin', name: 'json-decoder' };
  }

  return null;
};

const sequenceConversion = (name: string, args: readonly Value[]): Value | null => {
  const [input] = args;

  if ((name === 'set' || name === 'frozenset') && args.length <= 1) {
    requireData(args);

    return setCandidates(name, args) ?? data;
  }

  if (!['tuple', 'iter', 'reversed'].includes(name) || args.length !== 1 || input === undefined) {
    return null;
  }

  requireData(args);
  const lazy = name !== 'tuple';

  if (lazy) {
    for (const container of containersOf(input)) {
      guardIteration(container);
    }
  }

  if (input.kind !== 'list' || input.opaque === true) {
    return opaqueView(input);
  }

  // Iterators share a cursor. A later conversion may see only a suffix,
  // so no position or length of a lazy sequence can establish a target.
  return {
    kind: 'list',
    items: [...input.items],
    ...((lazy || input.unordered === true) && { unordered: true }),
  };
};

const byteConversion = (name: string, args: readonly Value[]): Value | null => {
  if (
    ['bytes', 'bytearray'].includes(name) ||
    (name === 're.escape' && args[0]?.kind === 'bytes')
  ) {
    requireData(args);

    return { kind: 'bytes' };
  }

  return null;
};

const pairedSequence = (name: string, args: readonly Value[]): Value => {
  // Pairing lines of an already inspected open() reads nothing beyond that open().
  requireData(args.map((arg) => (arg.kind === 'file' ? data : arg)));
  const [first] = args;

  if (name === 'zip') {
    return zippedSequence(args);
  }

  return first === undefined || first.kind === 'file' ? data : indexedSequence(first);
};

const builtinCall = (name: string, args: readonly Value[]): Value | null => {
  if (name === 'Bun.Transpiler') {
    return transpiler(args);
  }

  const infinite = infiniteCall(name, args);

  if (infinite !== null) {
    return infinite;
  }

  const object = objectCall(name, args);

  if (object !== null) {
    return object;
  }

  const converted = sequenceConversion(name, args) ?? byteConversion(name, args);

  if (converted !== null) {
    return converted;
  }

  const inspected = introspectionCall(name, args) ?? moduleBuiltin(name, args);

  if (inspected !== null) {
    return inspected;
  }

  if (['Intl.DateTimeFormat', 'Intl.NumberFormat'].includes(name)) {
    requireData(args);

    return { kind: 'builtin', name: 'intl-format' };
  }

  if (constructors.has(name) || (name.startsWith('datetime.') && pureCalls.has(name))) {
    requireData(args);

    return name === 'Array' ? data : { kind: 'builtin', name: name.split('.')[0] ?? name };
  }

  if (name === 'enumerate' || name === 'zip') {
    return pairedSequence(name, args);
  }

  if (pureCalls.has(name) || conversions.has(name) || builtinExceptions.has(name)) {
    requireData(args);

    return data;
  }

  if (name === 'crypto.createHash') {
    requireData(args);

    return { kind: 'hash' };
  }

  return null;
};

const builtinMethods: Readonly<Record<string, Readonly<Record<string, Value>>>> = {
  'python-match': {
    group: text,
    groups: data,
    groupdict: data,
    expand: text,
    start: data,
    end: data,
    span: data,
  },
  'python-bytes-match': {
    group: { kind: 'bytes' },
    groups: data,
    groupdict: data,
    expand: { kind: 'bytes' },
    start: data,
    end: data,
    span: data,
  },
  'python-regex': {
    finditer: { kind: 'data' as const },
    findall: { kind: 'data' as const },
    search: { kind: 'data' as const },
    match: { kind: 'data' as const },
    fullmatch: { kind: 'data' as const },
    split: { kind: 'data' as const },
    subn: { kind: 'data' as const },
    sub: { kind: 'text' as const },
  },
  'io-buffer': {
    write: { kind: 'data' as const },
    writelines: { kind: 'data' as const },
    getvalue: { kind: 'text' as const },
    read: { kind: 'text' as const },
    readline: { kind: 'text' as const },
    readlines: { kind: 'data' as const },
    seek: { kind: 'data' as const },
    tell: { kind: 'data' as const },
    truncate: { kind: 'data' as const },
    flush: { kind: 'data' as const },
    close: { kind: 'data' as const },
  },
  'sequence-matcher': {
    get_opcodes: { kind: 'data' as const },
    get_matching_blocks: { kind: 'data' as const },
    ratio: { kind: 'data' as const },
    quick_ratio: { kind: 'data' as const },
  },
  'json-decoder': { raw_decode: { kind: 'data' as const }, decode: { kind: 'data' as const } },
  'tar-info': {
    isdir: { kind: 'data' as const },
    isfile: { kind: 'data' as const },
    isreg: { kind: 'data' as const },
    issym: { kind: 'data' as const },
    islnk: { kind: 'data' as const },
  },
  'tar-file': {
    read: { kind: 'text' as const },
    readline: { kind: 'text' as const },
    readlines: { kind: 'data' as const },
    close: { kind: 'data' as const },
  },
  'xml-tree': {
    getroot: { kind: 'builtin', name: 'xml-element' },
    find: { kind: 'builtin', name: 'xml-element' },
    findall: { kind: 'sequence', item: { kind: 'builtin', name: 'xml-element' } },
    iter: { kind: 'sequence', item: { kind: 'builtin', name: 'xml-element' } },
    findtext: { kind: 'text' as const },
  },
  'xml-element': {
    find: { kind: 'builtin', name: 'xml-element' },
    findall: { kind: 'sequence', item: { kind: 'builtin', name: 'xml-element' } },
    iter: { kind: 'sequence', item: { kind: 'builtin', name: 'xml-element' } },
    iterfind: { kind: 'sequence', item: { kind: 'builtin', name: 'xml-element' } },
    findtext: { kind: 'text' as const },
    itertext: { kind: 'data' as const },
    get: { kind: 'text' as const },
    items: { kind: 'data' as const },
    keys: { kind: 'data' as const },
  },
  'temp-directory': { cleanup: { kind: 'data' as const } },
  Random: {
    random: { kind: 'data' as const },
    randint: { kind: 'data' as const },
    randrange: { kind: 'data' as const },
    choice: { kind: 'data' as const },
    choices: { kind: 'data' as const },
    sample: { kind: 'data' as const },
    uniform: { kind: 'data' as const },
    seed: { kind: 'data' as const },
    gauss: { kind: 'data' as const },
    getrandbits: { kind: 'data' as const },
  },
  'csv-writer': {
    writeheader: { kind: 'data' as const },
    writerow: { kind: 'data' as const },
    writerows: { kind: 'data' as const },
  },
  Date: {
    toISOString: { kind: 'text' as const },
    toJSON: { kind: 'data' as const },
    toString: { kind: 'text' as const },
    getTime: { kind: 'data' as const },
    getFullYear: { kind: 'data' as const },
    getMonth: { kind: 'data' as const },
    getDate: { kind: 'data' as const },
    getUTCFullYear: { kind: 'data' as const },
  },
  Set: {
    has: { kind: 'data' as const },
    values: { kind: 'data' as const },
    keys: { kind: 'data' as const },
    entries: { kind: 'data' as const },
    delete: { kind: 'data' as const },
    clear: { kind: 'data' as const },
    add: { kind: 'builtin', name: 'Set' },
  },
  Map: {
    get: { kind: 'data' as const },
    has: { kind: 'data' as const },
    values: { kind: 'data' as const },
    keys: { kind: 'data' as const },
    entries: { kind: 'data' as const },
    delete: { kind: 'data' as const },
    clear: { kind: 'data' as const },
    set: { kind: 'builtin', name: 'Map' },
  },
  'intl-format': { resolvedOptions: { kind: 'data' as const }, format: { kind: 'text' as const } },
  'fs-stat': {
    isFile: data,
    isDirectory: data,
    isSymbolicLink: data,
    isBlockDevice: data,
    isCharacterDevice: data,
    isFIFO: data,
    isSocket: data,
  },
  Headers: {
    get: text,
    has: data,
    getSetCookie: data,
    entries: data,
    values: data,
    keys: data,
    append: data,
    set: data,
    delete: data,
  },
  TextDecoder: { decode: text },
  TextEncoder: { encode: data },
  RegExp: { test: { kind: 'data' as const }, exec: { kind: 'data' as const } },
  URL: { toString: { kind: 'text' as const }, toJSON: { kind: 'text' as const } },
  URLSearchParams: {
    toString: { kind: 'text' as const },
    get: { kind: 'data' as const },
    getAll: { kind: 'data' as const },
    has: { kind: 'data' as const },
    entries: { kind: 'data' as const },
    keys: { kind: 'data' as const },
    values: { kind: 'data' as const },
  },
  datetime: {
    isoformat: { kind: 'text' as const },
    strftime: { kind: 'text' as const },
    timestamp: { kind: 'data' as const },
    date: { kind: 'data' as const },
    time: { kind: 'data' as const },
    total_seconds: { kind: 'data' as const },
  },
};

const builtinMethod = (receiver: string, name: string, args: readonly Value[]): Value | null => {
  const python = pythonDataMethod(receiver, name, args);

  if (python !== null) {
    return python;
  }

  if (receiver === 'python-bytes-regex') {
    const result = builtinMethods['python-regex']?.[name];

    if (result !== undefined) {
      requireData(args);

      return name === 'sub' ? { kind: 'bytes' } : data;
    }
  }

  if (receiver === 'zip-info' && name === 'is_dir' && args.length === 0) {
    return data;
  }

  if (receiver === 'transpiler') {
    return transpile(name, args);
  }

  const result =
    Object.hasOwn(builtinMethods, receiver) && Object.hasOwn(builtinMethods[receiver] ?? {}, name)
      ? builtinMethods[receiver]?.[name]
      : undefined;

  if (result !== undefined) {
    requireData(args);

    return result;
  }

  return null;
};

const builtinProperties: Readonly<Record<string, Readonly<Record<string, Value>>>> = {
  'fs-stat': {
    size: data,
    mtime: data,
    ctime: data,
    atime: data,
    birthtime: data,
    mtimeMs: data,
    ctimeMs: data,
    atimeMs: data,
    birthtimeMs: data,
    mode: data,
    ino: data,
    nlink: data,
    uid: data,
    gid: data,
    blocks: data,
  },

  'tar-info': {
    name: { kind: 'text' },
    linkname: { kind: 'text' },
    size: { kind: 'data' },
    mtime: { kind: 'data' },
    mode: { kind: 'data' },
    uid: { kind: 'data' },
    gid: { kind: 'data' },
  },
  'xml-element': {
    tag: { kind: 'text' },
    text: { kind: 'text' },
    tail: { kind: 'text' },
    attrib: { kind: 'data' },
  },
  // Every temporary directory is modeled as one fixed path inside the system temp directory.
  'temp-directory': { name: { kind: 'string', value: TEMP_DIRECTORY } },
  'zip-info': {
    filename: { kind: 'text' },
    file_size: { kind: 'data' },
    compress_size: { kind: 'data' },
    CRC: { kind: 'data' },
    date_time: { kind: 'data' },
  },
  'process-result': {
    status: { kind: 'data' },
    signal: { kind: 'data' },
    pid: { kind: 'data' },
    exitCode: { kind: 'data' },
    exited: { kind: 'data' },
    error: { kind: 'data' },
    stdout: { kind: 'text' as const },
    stderr: { kind: 'text' as const },
    returncode: { kind: 'data' as const },
  },
  Map: { size: { kind: 'data' as const } },
  Set: { size: { kind: 'data' as const } },
  URL: {
    searchParams: { kind: 'builtin', name: 'URLSearchParams' },
    href: { kind: 'text' as const },
    origin: { kind: 'text' as const },
    protocol: { kind: 'text' as const },
    host: { kind: 'text' as const },
    hostname: { kind: 'text' as const },
    port: { kind: 'text' as const },
    pathname: { kind: 'text' as const },
    search: { kind: 'text' as const },
    hash: { kind: 'text' as const },
    username: { kind: 'text' as const },
    password: { kind: 'text' as const },
  },
  RegExp: {
    source: { kind: 'text' as const },
    flags: { kind: 'text' as const },
    global: { kind: 'data' as const },
    ignoreCase: { kind: 'data' as const },
    multiline: { kind: 'data' as const },
    unicode: { kind: 'data' as const },
    sticky: { kind: 'data' as const },
    dotAll: { kind: 'data' as const },
    lastIndex: { kind: 'data' as const },
  },
  datetime: {
    year: { kind: 'data' as const },
    month: { kind: 'data' as const },
    day: { kind: 'data' as const },
    hour: { kind: 'data' as const },
    minute: { kind: 'data' as const },
    second: { kind: 'data' as const },
    microsecond: { kind: 'data' as const },
    days: { kind: 'data' as const },
    seconds: { kind: 'data' as const },
    microseconds: { kind: 'data' as const },
  },
};

// A record class has no code of its own: its members and its instances are inert records, and
// an instance field is inert data.
const builtinProperty = (receiver: string, member: string): Value | null => {
  if (receiver === 'record-class') {
    return { kind: 'builtin', name: 'record' };
  }

  if (receiver === 'python-ast') {
    return ['body', 'orelse', 'decorator_list', 'targets'].includes(member)
      ? { kind: 'sequence', item: { kind: 'builtin', name: 'python-ast' } }
      : data;
  }

  if (receiver === 'record') {
    return data;
  }

  return tableProperty(receiver, member);
};

const tableProperty = (receiver: string, member: string): Value | null =>
  Object.hasOwn(builtinProperties, receiver) &&
  Object.hasOwn(builtinProperties[receiver] ?? {}, member)
    ? (builtinProperties[receiver]?.[member] ?? null)
    : null;

const dataProperties = new Set([
  'module.builtinModules',
  'import.meta.url',
  'import.meta.main',
  'import.meta.filename',
  'import.meta.dirname',
  'process.execPath',
  'process.ppid',
  'process.exitCode',
  'unicodedata.unidata_version',
  'Deno.version.deno',
  'Deno.version.v8',
  'Deno.version.typescript',
  'Deno.build.os',
  'Deno.build.arch',
  'process.release.name',
  'os.devnull',
  'sys.maxsize',
  'sys.byteorder',
  'uuid.NAMESPACE_DNS',
  'uuid.NAMESPACE_URL',
  'uuid.NAMESPACE_OID',
  'uuid.NAMESPACE_X500',
  'uuid.RESERVED_NCS',
  'uuid.RFC_4122',
  'time.timezone',
  'time.altzone',
  'time.daylight',
  'time.tzname',
  'math.tau',
  're.U',
  're.L',
  're.VERBOSE',
  're.ASCII',
  're.UNICODE',
  're.error',
  'string.printable',
  'string.octdigits',
  'io.SEEK_SET',
  'io.SEEK_CUR',
  'io.SEEK_END',
  'decimal.ROUND_UP',
  'decimal.ROUND_DOWN',
  'decimal.ROUND_CEILING',
  'decimal.ROUND_FLOOR',
  'decimal.ROUND_HALF_UP',
  'decimal.ROUND_HALF_DOWN',
  'decimal.ROUND_HALF_EVEN',
  'decimal.ROUND_05UP',
  'decimal.InvalidOperation',
  'struct.error',
  'binascii.Error',
  'json.JSONDecodeError',
  'datetime.UTC',
  'datetime.MINYEAR',
  'datetime.MAXYEAR',
  'dataclasses.MISSING',
  'typing.TYPE_CHECKING',
  'process.argv',
  'process.platform',
  'process.version',
  'Deno.args',
  'process.versions',
  'process.arch',
  'process.pid',
  'Bun.version',
  // Bun.argv includes raw launcher flags. It must not inherit the script
  // argument positions used for process.argv.
  'Bun.argv',
  'datetime.timezone.utc',
  'sys.version',
  'sys.version_info',
  'sys.platform',
  'sys.argv',
  'os.sep',
  'os.linesep',
  'os.name',
  'os.pathsep',
  'os.curdir',
  'os.pardir',
  'Math.PI',
  'Math.E',
  'Math.LN2',
  'Math.LN10',
  'Number.MAX_SAFE_INTEGER',
  'Number.MIN_SAFE_INTEGER',
  'Number.NaN',
  'Number.POSITIVE_INFINITY',
  'Number.NEGATIVE_INFINITY',
  'csv.QUOTE_ALL',
  'csv.QUOTE_MINIMAL',
  'csv.QUOTE_NONE',
  'csv.QUOTE_NONNUMERIC',
  'csv.QUOTE_NOTNULL',
  'csv.QUOTE_STRINGS',
  'math.pi',
  'math.e',
  'math.inf',
  'math.nan',
  're.S',
  're.I',
  're.M',
  're.X',
  're.A',
  're.DOTALL',
  're.IGNORECASE',
  're.MULTILINE',
  'string.ascii_letters',
  'string.ascii_lowercase',
  'string.ascii_uppercase',
  'string.digits',
  'string.hexdigits',
  'string.punctuation',
  'string.whitespace',
]);

export {
  builtinCall,
  builtinMethod,
  builtinProperty,
  dataProperties,
  builtinExceptions,
  isBuiltinException,
  environmentName,
  hashConstructor,
  isPureCall,
  TEMP_DIRECTORY,
};
