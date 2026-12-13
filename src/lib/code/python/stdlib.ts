import { isBuiltinException } from '../builtins';
import { data, requireData, text } from '../data';
import { shallowCopy } from '../evaluation/references';
import { failInspection } from '../syntax';
import type { Value } from '../types';

// All nodes describe source as data. No parsed source, literal_eval result or
// synthesized AST can supply a trusted execution target.
const tree: Value = { kind: 'builtin', name: 'python-ast' };

const AST_TEXT = new Set([
  'ast.dump',
  'ast.unparse',
  'ast.get_source_segment',
  'ast.get_docstring',
]);

const COMPRESS = /^(?:gzip|bz2|lzma)\.(?:decompress|compress)$/u;

const inertCopy = (name: string, args: readonly Value[]): Value => {
  const [source] = args;

  if (args.length !== 1 || source === undefined) {
    return failInspection('Copying requires a single inert object.');
  }

  requireData(args);

  if (source.kind === 'object' || source.kind === 'list') {
    // A shallow copy shares nested values. Keep their identity so mutating
    // a child through either owner invalidates the other owner's analysis.
    return name === 'copy.deepcopy' ? data : shallowCopy(source);
  }

  return source;
};

const contextManager = (name: string, args: readonly Value[]): Value | null => {
  if (name === 'contextlib.suppress') {
    if (args.length === 0 || !args.every((value) => isBuiltinException(value))) {
      return failInspection('Exception suppression requires known built-in exception types.');
    }

    return { kind: 'builtin', name: 'suppress' };
  }

  if (name === 'contextlib.redirect_stdout' || name === 'contextlib.redirect_stderr') {
    const [buffer] = args;

    if (args.length === 1 && buffer?.kind === 'builtin' && buffer.name === 'io-buffer') {
      return buffer;
    }

    return failInspection('Stream redirection needs a local memory buffer.');
  }

  return null;
};

const stdlibCall = (name: string, args: readonly Value[]): Value | null => {
  if (name === 'copy.copy' || name === 'copy.deepcopy') {
    return inertCopy(name, args);
  }

  if (name.startsWith('contextlib.')) {
    return contextManager(name, args);
  }

  if (COMPRESS.test(name)) {
    requireData(args);

    return { kind: 'bytes' };
  }

  if (!name.startsWith('ast.')) {
    return null;
  }

  requireData(args);

  if (name === 'ast.parse') {
    return tree;
  }

  if (name === 'ast.walk' || name === 'ast.iter_child_nodes') {
    return { kind: 'sequence', item: tree };
  }

  if (AST_TEXT.has(name)) {
    return text;
  }

  return name === 'ast.literal_eval' || name === 'ast.iter_fields' ? data : null;
};

export { stdlibCall };
