import path from 'node:path';

import type { SyntaxNode } from '@lezer/common';

import { data, requireData, text } from '../data';
import { joinValues } from '../evaluation/choices';
import { explicitTargets } from '../evaluation/targets';
import { recordOperation } from '../operations';
import { isPackageJsonSpecifier } from '../package-json-module';
import { failInspection } from '../syntax';
import type { CodeLanguage, CodeOperation, Value } from '../types';
import {
  isLocalModuleSpecifier,
  moduleName,
  REVIEWED_MODULE_PREFIX,
  symbol,
  textValue,
} from '../values';

interface ModuleContext {
  readonly language: CodeLanguage;
  readonly cwd: string | null;
  readonly operations: CodeOperation[];
  readonly isDataModule?: ((target: string) => boolean) | undefined;
}

type ImportForm = 'literal' | 'computed' | 'require' | 'builtin';

// Relative imports in an inline script use its startup directory even after
// chdir. Do not resolve a relative name against the hook process by accident.
const resolveImport = (
  specifier: string,
  node: SyntaxNode,
  context: ModuleContext,
  form: ImportForm = 'literal',
): Value => {
  const { language, cwd, operations } = context;
  const range = { start: node.from, end: node.to };
  const origin = { cwd, range, operations };

  if (form === 'builtin') {
    return symbol(moduleName(specifier, language));
  }

  if (!isLocalModuleSpecifier(specifier)) {
    // Only Node is modeled. Bun and tsx can remap bare names through tsconfig paths.
    if (form === 'require' && language === 'javascript' && isPackageJsonSpecifier(specifier)) {
      recordOperation(origin, { kind: 'json-package', specifier, range });

      return data;
    }

    return symbol(moduleName(specifier, language));
  }

  if (
    specifier.startsWith('//') ||
    /[\\%?#\0\r\n\t]/u.test(specifier) ||
    specifier.trimEnd() !== specifier ||
    (cwd === null && !path.isAbsolute(specifier))
  ) {
    return failInspection('A local module needs an unambiguous path and a known base directory.');
  }

  // Check traversal on the original spelling before path.resolve removes "..".
  const json = specifier.endsWith('.json');
  recordOperation(origin, { kind: json ? 'json-module' : 'local-module', path: specifier, range });

  const target = cwd === null ? path.resolve(specifier) : path.resolve(cwd, specifier);

  if (json || context.isDataModule?.(target) === true) {
    return data;
  }

  if (form !== 'literal') {
    return failInspection(
      'A computed or CommonJS import may only load inspected data or a builtin.',
    );
  }

  return symbol(`${REVIEWED_MODULE_PREFIX}${target}`);
};

const runtimeImport = (
  source: Value | undefined,
  node: SyntaxNode,
  context: ModuleContext,
  form: ImportForm,
): Value => {
  if (source?.kind !== 'string' && source?.kind !== 'string-set') {
    return failInspection('An import needs a bounded set of resolved module names.');
  }

  const modules = explicitTargets(source).map((specifier) =>
    resolveImport(specifier, node, context, form),
  );

  const [first] = modules;

  if (
    first?.kind === 'symbol' &&
    modules.every((m) => m.kind === 'symbol' && m.name === first.name)
  ) {
    return first;
  }

  return joinValues(modules);
};

const moduleBuiltin = (name: string, args: readonly Value[]): Value | null => {
  if (name === 'module.createRequire' && args.length === 1) {
    // A new origin cannot establish a local path. Only expose builtin
    // loading and resolve(), whose result stays unknown text.
    requireData(args);

    return symbol('builtin-require');
  }

  if (name === 'url.pathToFileURL') {
    requireData(args);

    return { kind: 'builtin', name: 'URL' };
  }

  if (['require.resolve', 'builtin-require.resolve', 'import.meta.resolve'].includes(name)) {
    requireData(args);

    return text;
  }

  if (name === 'url.fileURLToPath') {
    requireData(args);
    const [url] = args;

    if (
      args.length === 1 &&
      url?.kind === 'string' &&
      /^file:\/\/\/(?!\/)[A-Za-z0-9_./~-]*$/u.test(url.value)
    ) {
      return textValue(new URL(url.value).pathname);
    }

    return text;
  }

  return null;
};

export { moduleBuiltin, resolveImport, runtimeImport };

export type { ModuleContext };
