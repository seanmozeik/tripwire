import type { RuntimeFamily } from './names';
import { BUN_BOOL, BUN_VALUE, NODE_BOOL, NODE_VALUE } from './option-data';

type OptionKind = 'bool' | 'unknown' | 'value';

const lazySet = (words: readonly string[]): (() => ReadonlySet<string>) => {
  let cached: ReadonlySet<string> | undefined;

  return () => (cached ??= new Set(words));
};

const nodeValue = lazySet(NODE_VALUE);
const nodeBool = lazySet(NODE_BOOL);
const bunValue = lazySet(BUN_VALUE);
const bunBool = lazySet(BUN_BOOL);

// Flags of tsx and ts-node on top of the node flags tsx forwards.
const TSX_VALUE = new Set(['--tsconfig', '--ignore', '--include']);
const TSX_BOOL = new Set(['--no-cache', '--clear-screen', '--help', '--version', '-h', '-v']);

const TS_NODE_VALUE = new Set([
  '-r',
  '--require',
  '-O',
  '--compiler-options',
  '-P',
  '--project',
  '-D',
  '--ignore-diagnostics',
  '-I',
  '--ignore',
  '--cwd',
  '--dir',
  '--compiler',
  '--transpiler',
  '--cwd-mode',
  '--emit-compiled-to',
  '--prefer-ts-exts-from',
  '--logError',
  '--skip-project-from',
]);

const TS_NODE_BOOL = new Set([
  '-T',
  '--transpile-only',
  '--esm',
  '--swc',
  '-h',
  '--help',
  '-v',
  '--version',
  '-s',
  '--script-mode',
  '--cwd-mode',
  '--files',
  '--pretty',
  '--skip-project',
  '--skip-ignore',
  '--type-check',
  '--prefer-ts-exts',
  '--log-error',
  '--show-config',
]);

const foldName = (option: string): string =>
  option.startsWith('--') ? option.replaceAll('_', '-') : option;

// Options of other Node releases that the current help text does not list. The projects Tripwire
// guards pick their own Node through mise, so a flag from an older or newer release is still
// classified instead of denying an ordinary command.
const NODE_RELEASE_VALUE = new Set([
  '--experimental-default-type',
  '--experimental-specifier-resolution',
  '--experimental-policy',
  '--es-module-specifier-resolution',
  '--policy-integrity',
  '--experimental-test-isolation',
  '--experimental-loader',
  '--max-semi-space-size',
  '--max-heap-size',
  '--experimental-sea-config',
  '--openssl-shared-config',
  '--report-signal',
  '--experimental-permission-fs-read',
]);

// Node's experimental switches are booleans apart from the listed few.
const EXPERIMENTAL = /^--(?:no-)?experimental-[a-z0-9-]+$/u;

const nodeKind = (name: string): OptionKind => {
  if (nodeValue().has(name) || NODE_RELEASE_VALUE.has(name)) {
    return 'value';
  }

  if (nodeBool().has(name) || EXPERIMENTAL.test(name)) {
    return 'bool';
  }

  // V8 and Node accept a `--no-` prefix on boolean options.
  return name.startsWith('--no-') && nodeBool().has(`--${name.slice(5)}`) ? 'bool' : 'unknown';
};

const FAMILY_TABLES: Readonly<
  Partial<
    Record<RuntimeFamily, { value: () => ReadonlySet<string>; bool: () => ReadonlySet<string> }>
  >
> = {
  bun: { value: bunValue, bool: bunBool },
  'ts-node': { value: () => TS_NODE_VALUE, bool: () => TS_NODE_BOOL },
};

// Classify one literal option name (the text before any `=`). A value flag owns the next word
// unless the value is attached with `=`; an unknown flag could own it, so the caller decides.
const optionKind = (family: RuntimeFamily, option: string): OptionKind => {
  const name = foldName(option);
  const own = FAMILY_TABLES[family];

  if (own !== undefined) {
    if (own.value().has(name)) {
      return 'value';
    }

    return own.bool().has(name) ? 'bool' : 'unknown';
  }

  if (family === 'tsx') {
    if (TSX_VALUE.has(name)) {
      return 'value';
    }

    return TSX_BOOL.has(name) ? 'bool' : nodeKind(name);
  }

  return family === 'node' ? nodeKind(name) : 'unknown';
};

type PythonOption =
  | { readonly kind: 'flags'; readonly takesValue: boolean }
  | { readonly kind: 'interactive' }
  | { readonly kind: 'module' }
  | { readonly kind: 'source'; readonly prefix: string }
  | { readonly kind: 'unknown' };

const PYTHON_BOOL_LETTERS = new Set('bBdEhIOPqsSuvVx?');
const PYTHON_LONG_BOOL = new Set(['--help', '--help-env', '--help-xoptions', '--help-all']);
const PYTHON_LONG_VALUE = new Set(['--check-hash-based-pycs']);

// Python bundles single-letter flags, so `-Bc code`, `-uWignore`, and `-ic` all reach the option
// that ends the cluster: `-c` takes the program, `-m` a module, `-W` and `-X` a value.
const pythonOption = (token: string): PythonOption => {
  if (token.startsWith('--')) {
    const name = token.split('=')[0] ?? '';

    if (PYTHON_LONG_VALUE.has(name)) {
      return { kind: 'flags', takesValue: !token.includes('=') };
    }

    return name === '--version' || PYTHON_LONG_BOOL.has(name)
      ? { kind: 'flags', takesValue: false }
      : { kind: 'unknown' };
  }

  for (let index = 1; index < token.length; index += 1) {
    const letter = token[index] ?? '';

    if (letter === 'c') {
      return { kind: 'source', prefix: token.slice(0, index + 1) };
    }

    if (letter === 'm') {
      return { kind: 'module' };
    }

    // `-i` keeps reading code from standard input after the program ends.
    if (letter === 'i') {
      return { kind: 'interactive' };
    }

    if (letter === 'W' || letter === 'X') {
      return { kind: 'flags', takesValue: index === token.length - 1 };
    }

    if (!PYTHON_BOOL_LETTERS.has(letter)) {
      return { kind: 'unknown' };
    }
  }

  return { kind: 'flags', takesValue: false };
};

// A literal word that names a source file, so it is the script operand rather than inline code.
const SCRIPT_PATH = /^[\w@%+,./~-]+\.(?:[cm]?[jt]sx?|py[wz]?|tsx)$/u;

const isInteractiveFlag = (family: RuntimeFamily, token: string): boolean =>
  token === '--interactive' || (family !== 'bun' && token === '-i');

const isScriptPath = (value: string): boolean => SCRIPT_PATH.test(value);

export {
  isInteractiveFlag,
  isScriptPath,
  optionKind,
  pythonOption,
  type OptionKind,
  type PythonOption,
};
