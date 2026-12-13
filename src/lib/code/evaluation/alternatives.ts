import { failInspection } from '../syntax';
import type { Value } from '../types';
import { textValue } from '../values';
import { joinValues } from './choices';

// Distribute over inert path operands only. Avoid executing callback bodies,
// mutating calls or arbitrary process options for a guessed alternative.
const FILE_CALLS = new Set([
  'open',
  'gzip.open',
  'bz2.open',
  'lzma.open',
  'pathlib.Path',
  'pathlib.PosixPath',
  'os.remove',
  'os.unlink',
  'os.rmdir',
  'shutil.rmtree',
  'os.stat',
  'os.lstat',
  'os.mkdir',
  'os.makedirs',
  'os.path.isdir',
  'os.path.isfile',
  'os.path.exists',
  'os.path.join',
  'os.path.basename',
  'os.path.dirname',
  'os.path.abspath',
  'os.path.normpath',
  'path.join',
  'path.resolve',
  'path.normalize',
  'path.dirname',
  'path.basename',
  'fs.readFileSync',
  'fs.readFile',
  'fs.writeFile',
  'fs.writeFileSync',
  'fs.appendFileSync',
  'fs.appendFile',
  'fs.rmSync',
  'fs.unlinkSync',
  'fs.rmdirSync',
  'fs.rm',
  'fs.unlink',
  'fs.rmdir',
  'fs.existsSync',
  'fs.statSync',
  'fs.lstatSync',
  'fs.mkdirSync',
  'fs.mkdir',
  'Deno.readTextFile',
  'Deno.readTextFileSync',
  'Deno.writeTextFile',
  'Deno.writeTextFileSync',
  'Bun.write',
  'json.load',
  'plistlib.load',
  'tomllib.load',
]);

const variants = (value: Value): readonly Value[] => {
  if (value.kind === 'file-set') {
    return value.files;
  }

  if (value.kind === 'path-set') {
    return value.paths.map((path) => ({ kind: 'path', path }));
  }

  if (value.kind === 'string-set') {
    return value.values.map((item) => textValue(item));
  }

  return [value];
};

const isSet = (value: Value): boolean =>
  value.kind === 'string-set' || value.kind === 'file-set' || value.kind === 'path-set';

const alternativeCall = (
  fn: Value,
  args: readonly Value[],
  run: (fn: Value, args: readonly Value[]) => Value,
): Value | null => {
  if (fn.kind === 'method' && fn.receiver.kind === 'file-set') {
    const results: Value[] = [];

    for (const receiver of fn.receiver.files) {
      results.push(run({ ...fn, receiver }, args));
    }

    return joinValues(results);
  }

  if (fn.kind !== 'symbol' || !FILE_CALLS.has(fn.name) || !args.some((arg) => isSet(arg))) {
    return null;
  }

  let rows: Value[][] = [[]];

  for (const arg of args) {
    const items = variants(arg);

    if (rows.length * items.length > 16 || items.length === 0) {
      return failInspection('File operand choices exceed the inspection limit.');
    }

    rows = rows.flatMap((row) => items.map((item) => row.concat(item)));
  }

  return joinValues(rows.map((row) => run(fn, row)));
};

export { alternativeCall };
