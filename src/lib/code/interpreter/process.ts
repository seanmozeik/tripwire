import { directoryContext } from '../../working-directories';
import type { CallArguments } from '../arguments';
import { normalizeCallArguments } from '../call-signatures';
import { requireData, text } from '../data';
import { explicitTargets } from '../evaluation/targets';
import { resolveDirectories } from '../filesystem/directories';
import { recordProcess, type OperationContext } from '../operations';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { valueString } from '../values';
import { baseName, runtimeFamily } from './names';
import { argumentVectors, argvList, shellVectors, type Vectors } from './vectors';

const PYTHON = new Set([
  'subprocess.run',
  'subprocess.call',
  'subprocess.check_call',
  'subprocess.check_output',
  'subprocess.Popen',
]);

const NODE = new Set([
  'child_process.execFile',
  'child_process.execFileSync',
  'child_process.spawn',
  'child_process.spawnSync',
  'child_process.exec',
  'child_process.execSync',
]);

const BUN = new Set(['Bun.spawnSync', 'Bun.spawn']);

const requireExecutable = (argv: readonly string[]): readonly string[] => {
  if (argv[0] === undefined || argv[0] === '' || argv.some((arg) => arg.includes('\0'))) {
    return failInspection('A child process needs an executable and valid argument strings.');
  }

  return argv;
};

// Forward source only when the interpreter consumes stdin as code. Inline
// -c/-e scripts can also read data from stdin, which cannot supply a script.
const readsSource = (argv: readonly string[]): boolean => {
  const head = argv[0] ?? '';
  const family = runtimeFamily(head);

  if (family === null) {
    return (
      ['bash', 'sh', 'zsh', 'dash'].includes(baseName(head)) &&
      (argv.length === 1 || (argv.length === 2 && argv[1] === '-s'))
    );
  }

  for (const arg of argv.slice(1)) {
    if (['-', '/dev/stdin', '/dev/fd/0'].includes(arg)) {
      return true;
    }

    const flag =
      (family === 'python' && /^-[bBdEIOPqsSuv]+$/u.test(arg)) ||
      (family === 'node' && /^(?:--input-type=(?:module|commonjs)|--no-warnings)$/u.test(arg));

    if (arg !== '--' && !flag) {
      return false;
    }
  }

  return true;
};

const inputSources = (
  argv: readonly string[],
  options: ReadonlyMap<string, Value>,
): readonly (string | undefined)[] => {
  const input = options.get('input');

  if (input === undefined || !readsSource(argv)) {
    return [undefined];
  }

  const encoding = options.get('encoding');
  const sources = literalSources(input);

  if (
    sources.length === 0 ||
    (encoding !== undefined && !/^utf-?8$/iu.test(valueString(encoding))) ||
    options.has('errors') ||
    sources.some((source) => source.includes('\0'))
  ) {
    return failInspection('Interpreter input needs literal UTF-8 source.');
  }

  return sources;
};

const literalSources = (input: Value): readonly string[] => {
  if (input.kind === 'string' || input.kind === 'string-set') {
    return explicitTargets(input);
  }

  if (
    input.kind === 'bytes' &&
    input.value !== undefined &&
    Buffer.byteLength(input.value) === input.value.length
  ) {
    return [input.value];
  }

  return failInspection('Interpreter input needs literal UTF-8 source.');
};

const submit = (
  vectors: Vectors,
  options: ReadonlyMap<string, Value>,
  context: OperationContext,
): void => {
  const child = options.has('cwd')
    ? { ...context, ...directoryContext(resolveDirectories(options.get('cwd'), context)) }
    : context;

  // All combinations from this submission describe one child, not
  // concurrent siblings. A later iteration gets a new group.
  const group = context.operations.length;
  let variants = 0;

  for (const argv of vectors) {
    const command = requireExecutable(argv);
    const sources = inputSources(command, options);
    variants += sources.length * (child.cwdChoices?.length ?? 1);

    if (variants > 32) {
      return failInspection(
        'Too many combinations of child arguments, stdin and working directories.',
      );
    }

    for (const source of sources) {
      recordProcess(child, command, group, source);
    }
  }
};

const pythonCall = (
  fn: Extract<Value, { kind: 'symbol' }>,
  input: CallArguments,
  context: OperationContext,
): Value => {
  const keywords = new Map(input.keywords);
  const shell = keywords.get('shell');

  if (shell !== undefined && shell.kind !== 'boolean') {
    return failInspection('The subprocess shell option must be a literal boolean.');
  }

  keywords.delete('cwd');
  keywords.delete('shell');
  const args = normalizeCallArguments(fn, { ...input, keywords });

  if (args.length !== 1) {
    return failInspection('Subprocess positional options require review.');
  }

  const argv = shell?.value === true ? shellVectors(args[0]) : argumentVectors(argvList(args[0]));
  submit(argv, input.keywords, context);

  return fn.name === 'subprocess.check_output' ? text : { kind: 'builtin', name: 'process-result' };
};

const OPTION_NAMES = new Set([
  'cwd',
  'encoding',
  'timeout',
  'maxBuffer',
  'windowsHide',
  'input',
  'stdio',
  'shell',
]);

const BUN_OPTIONS = new Set([
  'cwd',
  'stdin',
  'stdout',
  'stderr',
  'stdio',
  'cmd',
  'timeout',
  'maxBuffer',
]);

const STREAMS = new Set(['ignore', 'pipe', 'inherit']);

const stream = (value: Value): boolean => value.kind === 'string' && STREAMS.has(value.value);

const checkStdio = (value: Value): void => {
  if (stream(value)) {
    return;
  }

  if (
    value.kind !== 'list' ||
    value.opaque === true ||
    value.unordered === true ||
    value.items.length !== 3 ||
    !value.items.every((item) => stream(item))
  ) {
    return failInspection(
      'Child streams need standard pipes, inherited descriptors or null devices.',
    );
  }
};

const checkedOptions = (value: Value | undefined, bun: boolean): ReadonlyMap<string, Value> => {
  if (value === undefined) {
    return new Map();
  }

  if (value.kind !== 'object' || value.opaque === true) {
    return failInspection('Child process options must be a known object.');
  }

  requireData([value]);

  const keys = bun ? BUN_OPTIONS : OPTION_NAMES;

  for (const [key, item] of value.entries) {
    if (!keys.has(key)) {
      return failInspection('Unsupported child process option.');
    }

    if (key === 'shell' && (item.kind !== 'boolean' || item.value)) {
      return failInspection('A custom shell or argument rejoining requires inspection.');
    }

    if (key === 'stdio') {
      checkStdio(item);
    }

    if (['stdin', 'stdout', 'stderr'].includes(key) && !stream(item)) {
      return failInspection('Uninspected child stream.');
    }

    if (key === 'encoding' && !Buffer.isEncoding(valueString(item))) {
      return failInspection('Unexpected child output encoding.');
    }
  }

  return value.entries;
};

const bunCall = (args: readonly Value[], context: OperationContext): Value => {
  const [first, second] = args;
  const combined = first?.kind === 'object';

  if (args.length > (combined ? 1 : 2)) {
    return failInspection('Unexpected Bun process arguments.');
  }

  const options = checkedOptions(combined ? first : second, true);

  if (!combined && options.has('cmd')) {
    return failInspection('Ambiguous Bun process command.');
  }

  submit(argumentVectors(argvList(combined ? options.get('cmd') : first)), options, context);

  return { kind: 'builtin', name: 'process-result' };
};

const nodeCall = (name: string, args: readonly Value[], context: OperationContext): Value => {
  const [first, second, third] = args;
  const shell = name === 'child_process.execSync' || name === 'child_process.exec';
  const vector = !shell && second?.kind === 'list';

  if (first === undefined || args.length > (vector ? 3 : 2)) {
    return failInspection('Unexpected child process arguments.');
  }

  const options = checkedOptions(vector ? third : second, false);

  if (shell && options.has('shell')) {
    return failInspection('A custom exec shell requires inspection.');
  }

  const argv = shell
    ? shellVectors(first)
    : argumentVectors([first, ...(vector ? argvList(second) : [])]);

  submit(argv, options, context);

  return name === 'child_process.execSync' || name === 'child_process.execFileSync'
    ? text
    : { kind: 'builtin', name: 'process-result' };
};

const processCall = (fn: Value, input: CallArguments, context: OperationContext): Value | null => {
  if (fn.kind !== 'symbol') {
    return null;
  }

  if (PYTHON.has(fn.name)) {
    return pythonCall(fn, input, context);
  }

  if (BUN.has(fn.name)) {
    return bunCall(input.positional, context);
  }

  if (NODE.has(fn.name)) {
    return nodeCall(fn.name, input.positional, context);
  }

  return null;
};

const isProcessCall = (name: string): boolean =>
  PYTHON.has(name) || NODE.has(name) || BUN.has(name);

export { isProcessCall, processCall };
