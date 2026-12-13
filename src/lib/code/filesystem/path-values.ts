import path from 'node:path';

import { data, requireData, text } from '../data';
import { failInspection } from '../syntax';
import type { CodeLanguage, Value } from '../types';
import { pythonJoin, textValue, valueString } from '../values';
import { opaqueOperand } from './metadata';

interface PathContext {
  readonly cwd: string | null;
  readonly home: string | null;
  readonly language: CodeLanguage;
}

const homePath = (context: PathContext): string => {
  if (context.home === null || !path.posix.isAbsolute(context.home)) {
    return failInspection('The interpreter home directory is not verified.');
  }

  return context.home;
};

const expandHome = (target: string, context: PathContext): string => {
  if (!target.startsWith('~')) {
    return target;
  }

  if (target !== '~' && !target.startsWith('~/')) {
    return failInspection('Another user home directory cannot be resolved statically.');
  }

  const home = homePath(context).replace(/\/+$/u, '');

  return home + target.slice(1) || '/';
};

const absolute = (parts: readonly string[], context: PathContext): string | null => {
  if (context.cwd !== null) {
    return path.posix.resolve(context.cwd, ...parts);
  }

  return parts.some((p) => path.posix.isAbsolute(p)) ? path.posix.resolve(...parts) : null;
};

const relative = (from: string, to: string, context: PathContext): string | null => {
  const left = absolute([from], context);
  const right = absolute([to], context);

  return left === null || right === null ? null : path.posix.relative(left, right);
};

const JS_PATH_METHODS = new Set([
  'resolve',
  'relative',
  'normalize',
  'join',
  'basename',
  'dirname',
  'extname',
  'parse',
  'isAbsolute',
]);

const jsPath = (name: string, args: readonly Value[], context: PathContext): Value | null => {
  if (!JS_PATH_METHODS.has(name)) {
    return null;
  }

  requireData(args);

  if (!args.every((item) => item.kind === 'string')) {
    return data;
  }

  const parts = args.map((item) => item.value);

  if (name === 'resolve') {
    const target = absolute(parts, context);

    return target === null ? text : textValue(target);
  }

  if (name === 'join') {
    return textValue(path.posix.join(...parts));
  }

  const [first, second] = parts;

  if (first === undefined) {
    return data;
  }

  if (name === 'relative' && second !== undefined) {
    const target = relative(first, second, context);

    return target === null ? text : textValue(target);
  }

  if (name === 'normalize') {
    return textValue(path.posix.normalize(first));
  }

  if (name === 'basename') {
    return textValue(path.posix.basename(first, second));
  }

  if (name === 'dirname') {
    return textValue(path.posix.dirname(first));
  }

  if (name === 'extname') {
    return textValue(path.posix.extname(first));
  }

  if (name === 'parse') {
    const parsed = path.posix.parse(first);
    const fields = ['root', 'dir', 'base', 'ext', 'name'] as const;

    return { kind: 'object', entries: new Map(fields.map((key) => [key, textValue(parsed[key])])) };
  }

  return data;
};

// Posixpath.join preserves repeated separators, a trailing slash and literal '..'.
// pathlib instead discards empty and current-directory components.
const stringJoin = (parts: readonly string[]): string => {
  let result = '';

  for (const part of parts) {
    if (part.startsWith('/') || result === '') {
      result = part;
    } else {
      result += result.endsWith('/') ? part : `/${part}`;
    }

    if (result.length > 65_536) {
      return failInspection('A resolved path exceeds its size limit.');
    }
  }

  return result;
};

const pythonSplit = (name: string, target: string): Value => {
  const slash = target.lastIndexOf('/') + 1;
  const prefix = target.slice(0, slash);
  const base = target.slice(slash);
  const dir = /^\/+$/u.test(prefix) ? prefix : prefix.replace(/\/+$/u, '');

  if (name === 'dirname') {
    return textValue(dir);
  }

  if (name === 'basename') {
    return textValue(base);
  }

  if (name === 'split') {
    return { kind: 'list', items: [textValue(dir), textValue(base)] };
  }

  const dot = base.lastIndexOf('.');
  const cut = dot > 0 && /[^.]/u.test(base.slice(0, dot)) ? slash + dot : target.length;

  return { kind: 'list', items: [textValue(target.slice(0, cut)), textValue(target.slice(cut))] };
};

const PY_PATH_METHODS = new Set([
  'join',
  'abspath',
  'relpath',
  'normpath',
  'dirname',
  'basename',
  'split',
  'splitext',
  'expanduser',
]);

const pyPath = (name: string, args: readonly Value[], context: PathContext): Value | null => {
  if (!PY_PATH_METHODS.has(name)) {
    return null;
  }

  requireData(args);

  if (!args.every((item) => item.kind === 'path' || item.kind === 'string')) {
    return data;
  }

  const parts = args.map((item) => valueString(item));

  if (name === 'join') {
    return textValue(stringJoin(parts));
  }

  const [first, second] = parts;

  if (first === undefined) {
    return data;
  }

  if (name === 'expanduser') {
    return textValue(expandHome(first, context));
  }

  if (name === 'abspath') {
    const target = absolute([first], context);

    return target === null || first.startsWith('//') ? text : textValue(target);
  }

  if (name === 'relpath') {
    const target = relative(second ?? '.', first, context);

    return target === null ? text : textValue(target || '.');
  }

  if (name === 'normpath') {
    if (first.startsWith('//')) {
      return text;
    }

    return textValue(path.posix.normalize(first).replace(/(?<=[^/])\/$/u, ''));
  }

  return pythonSplit(name, first);
};

const filesystemString = (first: Value | undefined): Value | null => {
  if (first?.kind === 'opaque-path' || first?.kind === 'text') {
    return text;
  }

  return first?.kind === 'path' || first?.kind === 'string' ? textValue(valueString(first)) : null;
};

const filesystemValueCall = (
  name: string,
  args: readonly Value[],
  context: PathContext,
): Value | null => {
  if (name === 'Bun.stdin.text') {
    if (args.length !== 0) {
      return failInspection('Bun stdin text accepts no arguments.');
    }

    return text;
  }

  if (name === 'pathlib.Path.home' || name === 'pathlib.PosixPath.home' || name === 'os.homedir') {
    if (args.length > 0) {
      return failInspection('Home directory lookup accepts no arguments.');
    }

    if (context.home === null) {
      return name === 'os.homedir' ? text : { kind: 'opaque-path' };
    }

    const home = homePath(context);

    return name === 'os.homedir' ? textValue(home) : { kind: 'path', path: pythonJoin([home]) };
  }

  if (name === 'os.fspath' && args.length === 1) {
    return filesystemString(args[0]);
  }

  if (context.language === 'python' && name.startsWith('os.path.')) {
    return pyPath(name.slice(8), args, context);
  }

  if (context.language !== 'python' && name.startsWith('path.')) {
    return jsPath(name.replace(/^path\.(?:posix\.)?/u, ''), args, context);
  }

  return null;
};

const changeName = (file: string, member: string, replacement: string): Value => {
  const { dir, base, name, ext } = path.posix.parse(file);

  if (!base || base === '.' || base === '..' || replacement.includes('/') || replacement === '..') {
    return failInspection('Expected one literal file name or suffix.');
  }

  if (member !== 'with_name' && (base.endsWith('.') || replacement === '.')) {
    return failInspection('A trailing dot has version-dependent suffix semantics.');
  }

  let result = replacement;

  if (member === 'with_suffix') {
    if (replacement !== '' && !replacement.startsWith('.')) {
      return failInspection('Expected a literal suffix.');
    }

    result = name + replacement;
  } else if (member === 'with_stem') {
    result = replacement + ext;
  }

  if (!result || result === '.') {
    return failInspection('Expected one literal file name.');
  }

  return { kind: 'path', path: pythonJoin([dir, result]) };
};

const constructedPath = (args: readonly Value[]): Value => {
  if (args.some((item) => opaqueOperand(item))) {
    requireData(args);

    return { kind: 'opaque-path' };
  }

  return { kind: 'path', path: pythonJoin(args.map((item) => valueString(item))) };
};

const pathlibMethod = (
  file: string,
  member: string,
  args: readonly Value[],
  context: PathContext,
): Value | null => {
  if (member === 'joinpath') {
    return constructedPath([textValue(file), ...args]);
  }

  if (args.length === 1 && ['with_name', 'with_suffix', 'with_stem'].includes(member)) {
    return args[0] !== undefined && opaqueOperand(args[0])
      ? { kind: 'opaque-path' }
      : changeName(file, member, valueString(args[0]));
  }

  if (args.length !== 0) {
    return null;
  }

  if (member === 'as_posix') {
    return textValue(file);
  }

  if (member === 'expanduser') {
    return { kind: 'path', path: pythonJoin([expandHome(file, context)]) };
  }

  if (member === 'absolute') {
    if (path.posix.isAbsolute(file)) {
      return { kind: 'path', path: file };
    }

    if (context.cwd === null) {
      return failInspection('An absolute path needs a known working directory.');
    }

    return { kind: 'path', path: pythonJoin([context.cwd, file]) };
  }

  if (member === 'is_absolute') {
    return data;
  }

  return null;
};

export { constructedPath, filesystemValueCall, pathlibMethod };
