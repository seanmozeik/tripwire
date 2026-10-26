import path from 'node:path';

import { resolveShellPath } from '../bash/cwd';
import type { CallArguments } from './arguments';
import { builtinCall, builtinMethod } from './builtins';
import { normalizeCallArguments } from './call-signatures';
import { callbackCall } from './callbacks';
import { data, dataCall, dataMethod, isData, requireData, text } from './data';
import { validateReadOptions, validateWriteOptions } from './file-options';
import { listedPaths } from './filesystem/path-listing';
import { filesystemValueCall } from './filesystem/path-values';
import { recordOperation, recordProcess, type OperationContext } from './operations';
import { isPackageJsonSpecifier } from './package-json-module';
import { pythonLibraryCall } from './python-library';
import { resolvePathCall } from './resolved-paths';
import { failInspection } from './syntax';
import { tarMethod } from './tarfile';
import type { CodeLanguage, Value } from './types';
import {
  moduleName,
  pythonJoin,
  REVIEWED_MODULE_PREFIX,
  symbol,
  textValue,
  unknown,
  valueString,
} from './values';
import { archiveCall } from './zipfile';

const FILE_OPERATIONS = new Map<string, 'delete' | 'read' | 'write' | 'truncate'>([
  ...[
    'os.remove',
    'os.unlink',
    'os.rmdir',
    'shutil.rmtree',
    'fs.rm',
    'fs.rmSync',
    'fs.unlink',
    'fs.unlinkSync',
    'fs.rmdir',
    'fs.rmdirSync',
    'Deno.remove',
    'Deno.removeSync',
  ].map((name): [string, 'delete'] => [name, 'delete']),
  ...['fs.readFile', 'fs.readFileSync', 'Deno.readTextFile', 'Deno.readTextFileSync'].map(
    (name): [string, 'read'] => [name, 'read'],
  ),
  ...[
    'fs.writeFile',
    'fs.writeFileSync',
    'fs.appendFile',
    'fs.appendFileSync',
    'Deno.writeTextFile',
    'Deno.writeTextFileSync',
  ].map((name): [string, 'write'] => [name, 'write']),
  ...['os.truncate', 'fs.truncate', 'fs.truncateSync'].map((name): [string, 'truncate'] => [
    name,
    'truncate',
  ]),
]);

const PROCESS = new Set([
  'subprocess.run',
  'subprocess.call',
  'subprocess.check_call',
  'subprocess.check_output',
  'subprocess.Popen',
  'child_process.execFile',
  'child_process.execFileSync',
  'child_process.spawn',
  'child_process.spawnSync',
]);

interface CallContext extends OperationContext {
  readonly callback: (fn: Value, args: readonly Value[], repeated?: boolean) => Value;
  readonly language: CodeLanguage;
  readonly changeCwd: (cwd: string | null) => void;
  readonly repeated: boolean;
}

const processArguments = (name: string, args: readonly Value[]): readonly string[] => {
  const [first, second] = args;

  if (name.startsWith('subprocess.')) {
    if (args.length !== 1 || first?.kind !== 'list' || first.opaque === true) {
      return failInspection('Subprocess options or shell execution require review.');
    }

    if (first.items.length === 0) {
      return failInspection('Empty subprocess argument list.');
    }

    return first.items.map((value) => valueString(value));
  }

  if (args.length > 2 || (second !== undefined && second.kind !== 'list')) {
    return failInspection('Subprocess options require review.');
  }

  return [
    valueString(first),
    ...(second?.kind === 'list' ? second.items.map((value) => valueString(value)) : []),
  ];
};

const pathEffect = (
  receiver: Extract<Value, { kind: 'path' | 'file' }>,
  member: string,
  args: readonly Value[],
  context: CallContext,
): Value | null => {
  if (receiver.kind === 'path' && ['rename', 'replace', 'symlink_to'].includes(member)) {
    const target = valueString(args[0]);

    if (args.length !== 1) {
      return failInspection('File transfer options require inspection.');
    }

    recordOperation(context, {
      kind: 'transfer',
      command: member === 'symlink_to' ? 'ln' : 'mv',
      sources: [member === 'symlink_to' ? target : receiver.path],
      destination: member === 'symlink_to' ? receiver.path : target,
      range: context.range,
    });

    return { kind: 'path', path: target };
  }

  if (receiver.kind === 'path' && ['resolve', 'readlink'].includes(member)) {
    return resolvePathCall(receiver.path, member, args, context);
  }

  if (receiver.kind === 'path' && member === 'with_name') {
    return {
      kind: 'path',
      path: path.posix.join(path.posix.dirname(receiver.path), valueString(args[0])),
    };
  }

  if (receiver.kind === 'path' && member === 'relative_to') {
    if (args.length !== 1) {
      return failInspection('Relative paths need one literal ancestor.');
    }

    const ancestor = valueString(args[0]);
    const relative = path.posix.relative(ancestor, receiver.path);

    if (
      path.posix.isAbsolute(ancestor) !== path.posix.isAbsolute(receiver.path) ||
      relative === '..' ||
      relative.startsWith('../')
    ) {
      return failInspection('The path is not below its literal ancestor.');
    }

    return { kind: 'path', path: relative.length === 0 ? '.' : relative };
  }

  if (
    receiver.kind === 'path' &&
    ['stat', 'is_symlink', 'exists', 'is_file', 'is_dir'].includes(member)
  ) {
    requireData(args);
    recordOperation(context, {
      kind: 'read',
      metadata: true,
      path: receiver.path,
      range: context.range,
    });

    return data;
  }

  return null;
};

const listPath = (
  directory: string,
  member: string,
  args: readonly Value[],
  context: CallContext,
): Value => {
  if (args.length !== (member === 'iterdir' ? 0 : 1)) {
    return failInspection('Directory listing options are not inspected.');
  }

  const [first] = args;
  const pattern = first === undefined ? undefined : valueString(first);
  const paths = listedPaths(directory, pattern, member === 'rglob', context);

  recordOperation(context, {
    kind: 'read',
    path: directory,
    range: context.range,
    listing: {
      recursive: member === 'rglob' || pattern?.includes('**') === true,
      pattern: pattern === undefined ? undefined : path.posix.join(directory, pattern),
      ...(paths.kind === 'list' && { snapshot: true }),
    },
  });

  return paths;
};

const pathCall = (
  receiver: Extract<Value, { kind: 'path' | 'file' }>,
  member: string,
  args: readonly Value[],
  context: CallContext,
): Value => {
  const extra = pathEffect(receiver, member, args, context);

  if (extra !== null) {
    return extra;
  }

  if (receiver.kind === 'path' && ['glob', 'rglob', 'iterdir'].includes(member)) {
    return listPath(receiver.path, member, args, context);
  }

  if (receiver.kind === 'file' && member === 'close' && args.length === 0) {
    return unknown;
  }

  const kinds: Readonly<Record<string, 'delete' | 'read' | 'write'>> =
    receiver.kind === 'path'
      ? {
          unlink: 'delete',
          rmdir: 'delete',
          read_text: 'read',
          read_bytes: 'read',
          write_text: 'write',
          write_bytes: 'write',
          mkdir: 'write',
        }
      : { read: 'read', readlines: 'read', readline: 'read', write: 'write' };

  const kind = kinds[member];

  if (kind === undefined) {
    return failInspection(`Unsupported ${receiver.kind} method: ${member}.`);
  }

  if (kind === 'read' && args.length > 0) {
    return failInspection('File read encoding and offset options require review.');
  }

  if (kind === 'write' && args.length !== (member === 'mkdir' ? 0 : 1)) {
    return failInspection('File write encoding and callback options require review.');
  }

  if (kind === 'write') {
    requireData(args);
  }

  recordOperation(context, { kind, path: receiver.path, range: context.range });

  if (kind === 'read' && member !== 'readlines') {
    return member === 'read_bytes' || receiver.binary === true ? { kind: 'bytes' } : text;
  }

  return data;
};

const openFile = (args: readonly Value[], context: CallContext): Value => {
  if (args.length > 2) {
    return failInspection('File opener options are not inspected.');
  }

  const mode = args[1] === undefined ? 'r' : valueString(args[1]);

  const access: Readonly<Record<string, 'read' | 'write'>> = {
    r: 'read',
    rb: 'read',
    rt: 'read',
    w: 'write',
    wb: 'write',
    wt: 'write',
    x: 'write',
    xb: 'write',
    xt: 'write',
    a: 'write',
    ab: 'write',
    at: 'write',
  };

  const kind = access[mode];

  if (kind === undefined) {
    return failInspection('Unsupported file open mode.');
  }

  const target = valueString(args[0]);
  recordOperation(context, { kind, path: target, range: context.range });

  return { kind: 'file', path: target, ...(mode.includes('b') && { binary: true }) };
};

const collectionMethod = (
  fn: Extract<Value, { kind: 'method' }>,
  args: readonly Value[],
): Value | null => {
  if (fn.receiver.kind === 'builtin') {
    return (
      builtinMethod(fn.receiver.name, fn.name, args) ??
      failInspection('Unsupported builtin method.')
    );
  }

  if (
    isData(fn.receiver) &&
    [
      'append',
      'extend',
      'insert',
      'push',
      'pop',
      'splice',
      'update',
      'clear',
      'add',
      'set',
      'sort',
      'reverse',
    ].includes(fn.name)
  ) {
    requireData([fn.receiver, ...args]);

    if (fn.receiver.kind === 'list' || fn.receiver.kind === 'object') {
      fn.receiver.opaque = true;
    }

    return data;
  }

  return null;
};

const bunMethod = (
  fn: Extract<Value, { kind: 'method' }>,
  args: readonly Value[],
  context: CallContext,
): Value | null => {
  if (fn.receiver.kind === 'image') {
    if (fn.name === 'write' && args.length === 1) {
      recordOperation(
        context,
        { kind: 'read', path: fn.receiver.path, range: context.range },
        { kind: 'write', path: valueString(args[0]), range: context.range },
      );

      return data;
    }

    if (['avif', 'webp', 'png', 'jpeg', 'resize', 'rotate'].includes(fn.name)) {
      requireData(args);

      return fn.receiver;
    }

    return failInspection('Uninspected image operation.');
  }

  if (fn.receiver.kind === 'bun-file') {
    if (fn.name === 'image' && args.length === 0) {
      return { kind: 'image', path: fn.receiver.path };
    }

    if (fn.name === 'write' && args.length === 1) {
      requireData(args);
      recordOperation(context, { kind: 'write', path: fn.receiver.path, range: context.range });

      return data;
    }

    if (fn.name === 'unlink' && args.length === 0) {
      recordOperation(context, { kind: 'delete', path: fn.receiver.path, range: context.range });

      return data;
    }

    if (
      !['json', 'text', 'arrayBuffer', 'bytes', 'exists', 'stat'].includes(fn.name) ||
      args.length !== 0
    ) {
      return failInspection('Unsupported Bun file read.');
    }

    recordOperation(context, {
      kind: 'read',
      ...((fn.name === 'exists' || fn.name === 'stat') && { metadata: true }),
      path: fn.receiver.path,
      range: context.range,
    });

    return fn.name === 'text' ? text : data;
  }

  return null;
};

const pathSetMethod = (
  receiver: Extract<Value, { kind: 'path-set' }>,
  member: string,
  args: readonly Value[],
  context: CallContext,
): Value => {
  const results = receiver.paths.map((target) =>
    pathCall({ kind: 'path', path: target }, member, args, context),
  );

  if (results.length > 0 && results.every((result) => result.kind === 'path')) {
    return {
      kind: 'path-set',
      paths: results.map((result) => (result.kind === 'path' ? result.path : '')),
    };
  }

  requireData(results);

  if (member === 'read_text') {
    return text;
  }

  return member === 'read_bytes' ? { kind: 'bytes' } : data;
};

const methodCall = (
  fn: Extract<Value, { kind: 'method' }>,
  args: readonly Value[],
  context: CallContext,
): Value => {
  if (fn.receiver.kind === 'path-set') {
    return pathSetMethod(fn.receiver, fn.name, args, context);
  }

  if (fn.receiver.kind === 'opaque-path') {
    requireData(args);

    if (['resolve', 'readlink', 'with_name', 'with_suffix'].includes(fn.name)) {
      return fn.receiver;
    }

    return failInspection('Filesystem-derived paths cannot authorize file operations.');
  }

  const extra = collectionMethod(fn, args);

  if (extra !== null) {
    return extra;
  }

  const bun = bunMethod(fn, args, context);

  if (bun !== null) {
    return bun;
  }

  if (fn.receiver.kind === 'hash') {
    requireData(args);

    if (fn.name === 'update' && args.length === 1) {
      return { kind: 'hash' };
    }

    if (fn.name === 'copy' && args.length === 0) {
      return { kind: 'hash' };
    }

    if (['digest', 'hexdigest'].includes(fn.name) && args.length <= 1) {
      return text;
    }

    return failInspection('Unsupported hash operation.');
  }

  if (fn.receiver.kind === 'archive') {
    return fn.receiver.format === 'tar'
      ? tarMethod(fn.name, args)
      : archiveCall(fn.receiver, fn.name, args, context);
  }

  return fn.receiver.kind === 'path' || fn.receiver.kind === 'file'
    ? pathCall(fn.receiver, fn.name, args, context)
    : dataMethod(fn.receiver, fn.name, args, context.language);
};

const printCall = (fn: Value, input: CallArguments): Value | null => {
  if (fn.kind === 'symbol' && fn.name === 'print') {
    for (const [key, value] of input.keywords) {
      if (
        key === 'file' &&
        value.kind === 'symbol' &&
        ['sys.stderr', 'sys.stdout'].includes(value.name)
      ) {
        requireData(input.positional);
      } else if (['sep', 'end', 'flush'].includes(key)) {
        requireData([value]);
      } else {
        return failInspection('Unsupported print destination or option.');
      }
    }

    requireData(input.positional);

    return data;
  }

  return null;
};

// Inert data holds no code, so calling it can only pass inert arguments and return data. This
// covers functions over data (operator.itemgetter), attributes that double as methods, and the
// constructors of field-only records.
const inertCall = (fn: Value, input: CallArguments, language: CodeLanguage): Value | null => {
  const inertArguments = [...input.positional, ...input.keywords.values()];

  if (fn.kind === 'builtin' && fn.name === 'record-class') {
    requireData(inertArguments);

    return { kind: 'builtin', name: 'record' };
  }

  if (
    (fn.kind === 'data' && language === 'python') ||
    (fn.kind === 'builtin' && fn.name === 'pure-callable')
  ) {
    requireData(inertArguments);

    return data;
  }

  return null;
};

const resolveCall = (fn: Value, input: CallArguments, context: CallContext): Value => {
  const callback = callbackCall(fn, input, context.callback, context.language);

  if (callback !== null) {
    return callback;
  }

  const printed = printCall(fn, input);

  if (printed !== null) {
    return printed;
  }

  const process = processCall(fn, input, context);

  if (process !== null) {
    return process;
  }

  const inert = inertCall(fn, input, context.language);

  if (inert !== null) {
    return inert;
  }

  const args = normalizeCallArguments(fn, input);

  if (fn.kind === 'method') {
    return methodCall(fn, args, context);
  }

  if (fn.kind !== 'symbol') {
    return failInspection('Dynamic call target.');
  }

  const { name } = fn;
  const directory = directoryCall(name, args, context);

  if (directory !== null) {
    return directory;
  }

  const builtin = builtinCall(name, args);

  if (builtin !== null) {
    return builtin;
  }

  const library = pythonLibraryCall(name, args, context);

  if (library !== null) {
    return library;
  }

  const fileEffect = transferCall(name, args, context);

  if (fileEffect !== null) {
    return fileEffect;
  }

  if (name === 'json.dump') {
    const [value, file] = args;

    if (args.length !== 2 || value === undefined || file?.kind !== 'file') {
      return failInspection('JSON output needs inert data and a known file handle.');
    }

    requireData([value]);
    recordOperation(context, { kind: 'write', path: file.path, range: context.range });

    return unknown;
  }

  const pure = dataCall(name, args, context);

  if (pure !== null) {
    return pure;
  }

  return effectCall(name, args, context);
};

const effectCall = (name: string, args: readonly Value[], context: CallContext): Value => {
  // The rule layer already required the module to be listed as reviewed. Its calls may only
  // receive inert data and return inert data, so they cannot hand a path back to the inspector.
  if (name.startsWith(REVIEWED_MODULE_PREFIX)) {
    requireData(args);

    return data;
  }

  if (name === 'require') {
    const target = valueString(args[0]);

    if (args.length === 1 && /^(?:\.{1,2}\/|\/).*\.json$/u.test(target)) {
      recordOperation(context, { kind: 'json-module', path: target, range: context.range });

      return data;
    }

    // Only Node is modeled: Bun and tsx can remap bare specifiers through tsconfig paths.
    if (args.length === 1 && context.language === 'javascript' && isPackageJsonSpecifier(target)) {
      recordOperation(context, { kind: 'json-package', specifier: target, range: context.range });

      return data;
    }

    return symbol(moduleName(target, context.language));
  }

  if (['pathlib.Path', 'pathlib.PosixPath'].includes(name)) {
    return { kind: 'path', path: pythonJoin(args.map((value) => valueString(value))) };
  }

  if (name === 'os.path.join') {
    return textValue(pythonJoin(args.map((value) => valueString(value))));
  }

  const filesystem = filesystemValueCall(name, args);

  if (filesystem !== null) {
    return filesystem;
  }

  if (name === 'path.join') {
    return textValue(path.posix.join(...args.map((value) => valueString(value))));
  }

  if (name === 'open') {
    return openFile(args, context);
  }

  if (name === 'Bun.write') {
    if (args.length !== 2) {
      return failInspection('Bun.write requires a path and inert content.');
    }

    requireData(args.slice(1));
    recordOperation(context, { kind: 'write', path: valueString(args[0]), range: context.range });

    return data;
  }

  if (name === 'process.exit' || name === 'sys.exit') {
    requireData(args);

    return data;
  }

  if (name === 'Bun.spawnSync') {
    recordProcess(context, processArguments('subprocess.run', args));

    return {
      kind: 'object',
      entries: new Map([
        ['stdout', text],
        ['stderr', text],
        ['exitCode', data],
      ]),
    };
  }

  if (name === 'Bun.file') {
    return bunFile(args);
  }

  const kind = FILE_OPERATIONS.get(name);

  if (kind !== undefined) {
    return fileOperation(name, kind, args, context);
  }

  return failInspection(`Call ${JSON.stringify(name)} has uninspected effects.`);
};

const bunFile = (args: readonly Value[]): Value => {
  if (args.length !== 1) {
    return failInspection('Bun.file requires one literal path.');
  }

  return { kind: 'bun-file', path: valueString(args[0]) };
};

const fileOperation = (
  name: string,
  kind: 'read' | 'write' | 'delete' | 'truncate',
  args: readonly Value[],
  context: CallContext,
): Value => {
  if (kind === 'read') {
    validateReadOptions(name, args);
  }

  if (kind === 'write') {
    validateWriteOptions(name, args);
  }

  if (
    kind === 'read' &&
    args[0]?.kind === 'number' &&
    args[0].value === 0 &&
    name.startsWith('fs.readFile')
  ) {
    return args[1]?.kind === 'string' ? text : data;
  }

  const target = valueString(args[0]);

  if (kind === 'write') {
    requireData(args.slice(1, 2));
  }

  recordOperation(context, { kind, path: target, range: context.range });

  if (kind === 'read') {
    const [, encoding] = args;

    return name.startsWith('Deno.') || encoding?.kind === 'string' || encoding?.kind === 'object'
      ? text
      : data;
  }

  return data;
};

const transferCommand = (name: string): 'mv' | 'cp' =>
  [
    'fs.rename',
    'fs.renameSync',
    'Deno.rename',
    'Deno.renameSync',
    'os.rename',
    'os.replace',
    'shutil.move',
  ].includes(name)
    ? 'mv'
    : 'cp';

const transferCall = (name: string, args: readonly Value[], context: CallContext): Value | null => {
  if (
    [
      'fs.statSync',
      'fs.lstatSync',
      'fs.existsSync',
      'fs.access',
      'fs.accessSync',
      'fs.stat',
      'fs.lstat',
      'os.stat',
      'os.lstat',
      'os.path.lexists',
      'os.path.exists',
      'os.path.isfile',
      'os.path.isdir',
      'os.path.islink',
      'os.path.getsize',
      'os.path.getmtime',
    ].includes(name)
  ) {
    if (args.length < 1 || args.length > (name.startsWith('fs.') ? 3 : 1)) {
      return failInspection('Metadata checks need a literal path and checked options.');
    }

    for (const option of args.slice(1)) {
      if (option.kind === 'closure' && name.startsWith('fs.') && !name.endsWith('Sync')) {
        requireData([context.callback(option, [data, data])]);
      } else {
        requireData([option]);
      }
    }

    recordOperation(context, {
      kind: 'read',
      metadata: true,
      path: valueString(args[0]),
      range: context.range,
    });

    return data;
  }

  if (['fs.readdirSync', 'os.listdir', 'os.walk'].includes(name)) {
    requireData(args.slice(1));
    recordOperation(context, {
      kind: 'read',
      path: valueString(args[0]),
      range: context.range,
      listing: { recursive: name === 'os.walk' || args.length > 1 },
    });

    return data;
  }

  if (name === 'fs.mkdirSync') {
    requireData(args.slice(1));
    recordOperation(context, { kind: 'write', path: valueString(args[0]), range: context.range });

    return data;
  }

  const copy = [
    'fs.copyFile',
    'fs.symlink',
    'Deno.copyFile',
    'Deno.copyFileSync',
    'Deno.symlink',
    'Deno.symlinkSync',
    'fs.copyFileSync',
    'shutil.copy',
    'shutil.copy2',
    'shutil.copyfile',
    'fs.symlinkSync',
    'os.symlink',
  ].includes(name);

  const move = [
    'fs.rename',
    'fs.renameSync',
    'Deno.rename',
    'Deno.renameSync',
    'os.rename',
    'os.replace',
    'shutil.move',
  ].includes(name);

  if (!copy && !move) {
    return null;
  }

  if (args.length !== 2) {
    return failInspection('File transfer options require inspection.');
  }

  const link = [
    'fs.symlink',
    'fs.symlinkSync',
    'Deno.symlink',
    'Deno.symlinkSync',
    'os.symlink',
  ].includes(name);

  recordOperation(context, {
    kind: 'transfer',
    command: link ? 'ln' : transferCommand(name),
    sources: [valueString(args[0])],
    destination: valueString(args[1]),
    range: context.range,
  });

  return data;
};

const processCall = (fn: Value, input: CallArguments, context: CallContext): Value | null => {
  if (fn.kind !== 'symbol' || !PROCESS.has(fn.name)) {
    return null;
  }

  const keywords = new Map(input.keywords);
  let { cwd } = context;

  if (keywords.has('cwd')) {
    const target = valueString(keywords.get('cwd'));
    cwd = resolveShellPath(target, cwd);
    keywords.delete('cwd');
  }

  const args = normalizeCallArguments(fn, { ...input, keywords });
  recordProcess({ ...context, cwd }, processArguments(fn.name, args));

  return fn.name === 'subprocess.check_output' ? text : { kind: 'builtin', name: 'process-result' };
};

const directoryCall = (
  name: string,
  args: readonly Value[],
  context: CallContext,
): Value | null => {
  if (['process.chdir', 'os.chdir'].includes(name)) {
    if (context.repeated || args.length !== 1) {
      return failInspection('Repeated or computed working-directory changes require inspection.');
    }

    const target = valueString(args[0]);
    context.changeCwd(resolveShellPath(target, context.cwd));

    return data;
  }

  if (['process.cwd', 'os.getcwd'].includes(name)) {
    if (args.length > 0) {
      return failInspection('Unexpected working-directory arguments.');
    }

    return context.cwd === null ? unknown : textValue(context.cwd);
  }

  return null;
};

export { resolveCall };
