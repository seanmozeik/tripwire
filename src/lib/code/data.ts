import { validateCodec, validateErrorHandler } from './codecs';
import { opaqueView, possibleItem, flattenedView, shallowCopy } from './evaluation/references';
import type { OperationContext } from './operations';
import { dictionaryView, dictionaryItems } from './python/dictionary';
import { setCandidates } from './python/sets';
import { checkStreamRead } from './resource-bounds';
import { failInspection } from './syntax';
import type { CodeLanguage, Value } from './types';
import { invalidateContainer } from './values';

// Inert data has no user-defined coercions or callables. Unknown bytes cannot
// authorize a path, a process argument, or a callable.
const data: Value = { kind: 'data' };
const text: Value = { kind: 'text' };

const INERT_SCALARS = new Set<Value['kind']>([
  'string',
  'string-set',
  'bytes',
  'number',
  'boolean',
  'text',
  'counter',
  'directory-entry',
  'data',
  'builtin',
  'path',
  'path-set',
  'opaque-path',
]);

const isData = (value: Value): boolean => {
  if (INERT_SCALARS.has(value.kind)) {
    return true;
  }

  const pending = [value];
  const seen = new Set<Value>();

  while (pending.length > 0) {
    const current = pending.pop();

    if (current !== undefined && !seen.has(current)) {
      seen.add(current);

      if (seen.size > 12_000) {
        return failInspection('Data exceeds the value inspection budget.');
      }

      if (current.kind === 'list') {
        pending.push(...current.items);
      } else if (current.kind === 'promise') {
        pending.push(current.result);
      } else if (current.kind === 'sequence') {
        pending.push(current.item);
      } else if (current.kind === 'dictionary-view') {
        pending.push(current.receiver);
      } else if (current.kind === 'object') {
        pending.push(...current.entries.values());
      } else if (!INERT_SCALARS.has(current.kind)) {
        return false;
      }
    }
  }

  return true;
};

const requireData = (values: readonly Value[]): void => {
  if (!values.every((value) => isData(value))) {
    failInspection('Only inert data can be passed to a data operation.');
  }
};

const replaceText = (args: readonly Value[], language: CodeLanguage): Value => {
  const [before, after, count] = args;

  const validCount =
    language === 'python' &&
    args.length === 3 &&
    count?.kind === 'number' &&
    Number.isSafeInteger(count.value);

  if (
    (!validCount && args.length !== 2) ||
    before === undefined ||
    after === undefined ||
    !(
      before.kind === 'string' ||
      before.kind === 'text' ||
      before.kind === 'data' ||
      (language !== 'python' && before.kind === 'builtin' && before.name === 'RegExp')
    ) ||
    !['string', 'text', 'data'].includes(after.kind)
  ) {
    return failInspection(
      'Text replacement needs two strings and an optional Python integer count.',
    );
  }

  return text;
};

// Non-mutating Array.prototype methods that return inert data for inert data.
const JS_PURE_ARRAY_METHODS = new Set([
  'indexOf',
  'lastIndexOf',
  'charCodeAt',
  'codePointAt',
  'localeCompare',
]);

const replaceBytes = (args: readonly Value[]): Value => {
  if (
    args.length < 2 ||
    args.length > 3 ||
    args[0]?.kind !== 'bytes' ||
    args[1]?.kind !== 'bytes'
  ) {
    return failInspection('Byte replacement needs byte pattern and replacement values.');
  }

  return { kind: 'bytes' };
};

const textMethod = (
  receiver: Value,
  name: string,
  args: readonly Value[],
  language: CodeLanguage,
): Value | null => {
  if (['string', 'string-set', 'text', 'data', 'bytes'].includes(receiver.kind)) {
    const result: Value = receiver.kind === 'bytes' ? { kind: 'bytes' } : text;

    if (name === 'join' && args.length === 1) {
      return result;
    }

    if (name === 'decode' || name === 'encode') {
      if (args.length > 2) {
        return failInspection(
          'Text conversion accepts only a standard encoding and error handler.',
        );
      }

      if (args[0] !== undefined) {
        validateCodec(args[0]);
      }

      if (args[1] !== undefined) {
        validateErrorHandler(args[1]);
      }

      return name === 'encode' ? { kind: 'bytes' } : text;
    }

    if (name === 'replace' || name === 'replaceAll') {
      if (receiver.kind === 'bytes') {
        return replaceBytes(args);
      }

      return replaceText(args, language);
    }

    if (
      [
        'strip',
        'rstrip',
        'lstrip',
        'removeprefix',
        'removesuffix',
        'trim',
        'lower',
        'upper',
        'toLowerCase',
        'toUpperCase',
        'slice',
        'substring',
        'toFixed',
        'toPrecision',
        'toString',
        'padStart',
        'padEnd',
        'repeat',
        'charAt',
        'trimStart',
        'trimEnd',
        'normalize',
        'toLocaleString',
        'format',
        'zfill',
        'ljust',
        'rjust',
        'center',
        'title',
        'capitalize',
        'swapcase',
        'casefold',
        'expandtabs',
      ].includes(name)
    ) {
      return result;
    }

    if (
      [
        'split',
        'splitlines',
        'startswith',
        'endswith',
        'startsWith',
        'endsWith',
        'includes',
        'find',
        'rfind',
        'rindex',
        'partition',
        'rpartition',
        'finditer',
        'rsplit',
        'isdigit',
        'isalpha',
        'isalnum',
        'isspace',
        'islower',
        'isupper',
        'isnumeric',
        'isdecimal',
        'start',
        'end',
        'span',
        'index',
        'indexOf',
        'match',
        'matchAll',
        'search',
        'test',
        'group',
        'groups',
        'groupdict',
        'hex',
      ].includes(name)
    ) {
      return data;
    }
  }

  return null;
};

const javascriptDataMethod = (
  receiver: Value,
  name: string,
  args: readonly Value[],
): Value | null => {
  if (name === 'at') {
    if (args.length !== 1) {
      return failInspection('at needs one inert index.');
    }

    requireData([receiver]);

    return possibleItem(receiver);
  }

  if (name === 'flat') {
    requireData([receiver]);

    return flattenedView(receiver);
  }

  if (name === 'slice' || name === 'concat') {
    requireData([receiver]);

    return opaqueView(
      receiver,
      args.flatMap((item) => [item, possibleItem(item)]),
    );
  }

  if (!isData(receiver)) {
    return null;
  }

  if (name === 'join') {
    return text;
  }

  return name === 'includes' || JS_PURE_ARRAY_METHODS.has(name) ? data : null;
};

// Methods of stdlib values held as inert data: numbers (decimal, fractions), dates, sets, lists,
// templates, and structs. None reads or writes outside the value, and every argument is data.
const PYTHON_DATA_METHODS: ReadonlySet<string> = new Set([
  'quantize',
  'to_integral_value',
  'to_integral_exact',
  'sqrt',
  'as_tuple',
  'as_integer_ratio',
  'is_nan',
  'is_finite',
  'is_infinite',
  'adjusted',
  'compare',
  'copy_abs',
  'limit_denominator',
  'bit_length',
  'bit_count',
  'to_bytes',
  'hex',
  'fromhex',
  'conjugate',
  'strftime',
  'isoformat',
  'astimezone',
  'timestamp',
  'weekday',
  'isoweekday',
  'isocalendar',
  'timetuple',
  'utctimetuple',
  'toordinal',
  'total_seconds',
  'utcoffset',
  'date',
  'time',
  'copy',
  'update',
  'pop',
  'popitem',
  'append',
  'extend',
  'insert',
  'remove',
  'add',
  'discard',
  'union',
  'intersection',
  'difference',
  'symmetric_difference',
  'issubset',
  'issuperset',
  'isdisjoint',
  'reverse',
  'clear',
  'translate',
  'maketrans',
  'isidentifier',
  'istitle',
  'isprintable',
  'isascii',
  'format_map',
  'fullmatch',
  'expand',
  'span',
  'pack',
  'unpack',
  'unpack_from',
  'iter_unpack',
  'substitute',
  'safe_substitute',
  'elements',
  'subtract',
  'total',
]);

const pythonCollectionResult = (receiver: Value, name: string, args: readonly Value[]): Value => {
  if (name === 'copy') {
    return shallowCopy(receiver);
  }

  if (['intersection', 'difference', 'union', 'symmetric_difference'].includes(name)) {
    return setCandidates(name, [receiver, ...args]) ?? data;
  }

  return data;
};

const dataMethod = (
  receiver: Value,
  name: string,
  args: readonly Value[],
  language: CodeLanguage,
): Value => {
  requireData(args);

  const view = language === 'python' ? dictionaryView(receiver, name, args) : null;

  if (view !== null) {
    return view;
  }

  const javascript = language === 'python' ? null : javascriptDataMethod(receiver, name, args);

  if (javascript !== null) {
    return javascript;
  }

  if (language === 'python' && receiver.kind === 'counter' && name === 'most_common') {
    if (args.length > 1) {
      return failInspection('Counter.most_common accepts at most one data argument.');
    }

    return data;
  }

  const result = textMethod(receiver, name, args, language);

  if (result !== null) {
    return result;
  }

  if (
    language === 'python' &&
    ['get', 'keys', 'values', 'items', 'count', 'index', 'setdefault'].includes(name) &&
    isData(receiver)
  ) {
    if (name === 'setdefault') {
      invalidateContainer(receiver, args.slice(1));
    }

    return name === 'get' || name === 'setdefault' ? possibleItem(receiver, args.slice(1)) : data;
  }

  if (language === 'python' && PYTHON_DATA_METHODS.has(name) && isData(receiver)) {
    return pythonCollectionResult(receiver, name, args);
  }

  return failInspection(`Unsupported data method: ${name}.`);
};

const jsonLoad = (args: readonly Value[], context?: OperationContext): Value => {
  const [input] = args;

  const knownInput =
    input?.kind === 'file' || (input?.kind === 'symbol' && input.name === 'sys.stdin');

  if (args.length !== 1 || !knownInput) {
    return failInspection('JSON load requires a known file or stdin without callbacks.');
  }

  if (input.kind === 'file') {
    checkStreamRead(input.path, context?.cwd ?? null);
  }

  return data;
};

const regexSubstitution = (args: readonly Value[]): Value => {
  const [pattern, replacement, input] = args;

  if (
    args.length < 3 ||
    args.length > 5 ||
    pattern === undefined ||
    replacement === undefined ||
    !['string', 'text', 'data', 'bytes'].includes(pattern.kind) ||
    !['string', 'text', 'data', 'bytes'].includes(replacement.kind) ||
    input === undefined
  ) {
    return failInspection('Regex substitution needs data-only pattern/replacement and one input.');
  }

  requireData([input, ...args.slice(3)]);

  return pattern.kind === 'bytes' || input.kind === 'bytes' ? { kind: 'bytes' } : text;
};

const pureDataCalls: ReadonlySet<string> = new Set([
  'len',
  'int',
  'float',
  'abs',
  'round',
  'sum',
  'sorted',
  'list',
  'bool',
  'min',
  'max',
  'any',
  'all',
  'str',
]);

const listConversion = (name: string, args: readonly Value[]): Value => {
  const [first] = args;
  const input = first?.kind === 'dictionary-view' ? dictionaryItems(first) : first;

  if (!['list', 'sorted'].includes(name) || args.length !== 1 || input === undefined) {
    return data;
  }

  if (input.kind !== 'list' || input.opaque === true) {
    return opaqueView(input);
  }

  // Preserve every candidate rather than guessing a sorted enumeration order.
  return {
    kind: 'list',
    items: [...input.items],
    ...((name === 'sorted' || input.unordered === true) && { unordered: true }),
  };
};

const dataCall = (
  name: string,
  args: readonly Value[],
  context?: OperationContext,
): Value | null => {
  if (name === 're.sub') {
    return regexSubstitution(args);
  }

  if (name === 'json.load' || name === 'tomllib.load') {
    return jsonLoad(args, context);
  }

  if (['json.loads', 'JSON.parse', 'json.dumps', 'JSON.stringify', 'str'].includes(name)) {
    requireData(args);

    if (args.length < 1 || args.length > (name === 'JSON.stringify' ? 3 : 1)) {
      return failInspection('JSON callbacks and serialization options require review.');
    }

    const [input] = args;

    if (name === 'json.loads' || name === 'JSON.parse') {
      return data;
    }

    return name === 'str' && input?.kind === 'string' ? input : text;
  }

  if (pureDataCalls.has(name)) {
    requireData(args);

    return listConversion(name, args);
  }

  if (['print', 'console.log', 'console.info', 'console.warn', 'console.error'].includes(name)) {
    requireData(args);

    return data;
  }

  if (
    [
      'sys.stdout.write',
      'sys.stderr.write',
      'process.stdout.write',
      'process.stderr.write',
    ].includes(name)
  ) {
    requireData(args);

    return data;
  }

  if (name === 'sys.stdin.read') {
    requireData(args);

    return text;
  }

  return null;
};

export { data, dataCall, dataMethod, isData, pureDataCalls, requireData, text };
