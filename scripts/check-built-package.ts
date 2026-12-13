// Checks a built dist directory (default: ./dist) before it is published. The build runs this
// against the staged output, so a failure never replaces the previous dist.
import { constants } from 'node:fs';
import { access, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { builtinModules } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { Transpiler } from 'bun';

import manifest from '../package.json' with { type: 'json' };

const projectRoot = path.join(import.meta.dirname, '..');
const distribution = path.resolve(process.argv[2] ?? path.join(projectRoot, 'dist'));

const expectedFiles = [
  'index.d.ts',
  'index.js',
  'tripwire-cli.js',
  'tripwire-hook.js',
  'tripwire-pi.js',
  'tripwire.js',
];

const executables = new Set(['tripwire-cli.js', 'tripwire-hook.js', 'tripwire.js']);
const launchers = new Set(['tripwire-cli.js', 'tripwire-hook.js']);

// Declared for consumers but imported only as types by the source, so no built file names them.
const typeOnlyDependencies = new Set(['@lezer/common']);

const declaredImports = new Set([
  ...Object.keys(manifest.dependencies),
  ...Object.keys(manifest.peerDependencies),
]);

// Only the library may import packages. Every other file is a standalone bundle.
const allowedPackages = (file: string): ReadonlySet<string> =>
  file === 'index.js' ? declaredImports : new Set();

const builtins = new Set(builtinModules);

const packageName = (specifier: string): string => {
  const [scopeOrName = '', name = ''] = specifier.split('/');

  return scopeOrName.startsWith('@') ? `${scopeOrName}/${name}` : scopeOrName;
};

const fail = (message: string): never => {
  throw new Error(`Built package check failed: ${message}`);
};

const listing = await readdir(distribution, { recursive: true });
const files = listing.toSorted();

if (JSON.stringify(files) !== JSON.stringify(expectedFiles)) {
  fail(`dist holds [${files.join(', ')}], expected [${expectedFiles.join(', ')}].`);
}

for (const file of executables) {
  const { mode } = await stat(path.join(distribution, file));

  if ((mode & 0o111) === 0) {
    fail(`${file} is not executable.`);
  }
}

const scanner = new Transpiler({ loader: 'js' });
const importedPackages = new Set<string>();

for (const file of expectedFiles.filter((name) => name.endsWith('.js'))) {
  const source = await readFile(path.join(distribution, file), 'utf8');
  const shebang = source.startsWith('#!') ? source.slice(0, source.indexOf('\n')) : undefined;

  if (executables.has(file) && shebang !== '#!/usr/bin/env bun') {
    fail(`${file} does not start with the Bun shebang.`);
  }

  // Bun's scanner reports static imports, re-exports, dynamic imports and require calls.
  const imports = scanner
    .scanImports(shebang === undefined ? source : source.slice(shebang.length))
    .map((entry) => entry.path);

  // The package root loads unrelated platform services. A fresh consumer
  // can resolve those services against a newer transitive Effect runtime.
  if (file === 'index.js' && imports.includes('@effect/platform-bun')) {
    fail('Import the required @effect/platform-bun submodule directly in the library.');
  }

  for (const specifier of imports) {
    if (specifier.startsWith('.') || specifier.startsWith('/')) {
      fail(`${file} imports the local file ${specifier}; each built file must stand alone.`);
    }

    const isBuiltin = specifier.startsWith('node:') || builtins.has(specifier);
    const name = packageName(specifier);

    if (!isBuiltin && !allowedPackages(file).has(name)) {
      fail(`${file} imports ${specifier}, which package.json does not declare for it.`);
    }

    if (!isBuiltin) {
      importedPackages.add(name);
    }
  }

  if (launchers.has(file) && imports.some((specifier) => !specifier.startsWith('node:'))) {
    fail(`${file} must import only node: modules.`);
  }
}

for (const name of declaredImports) {
  if (!importedPackages.has(name) && !typeOnlyDependencies.has(name)) {
    fail(`package.json declares ${name} but no built file imports it.`);
  }
}

// Typecheck a consumer against the declarations with library checking on, so a broken
// or unresolvable index.d.ts fails here and not in a consumer's build.
const consumerRoot = await mkdtemp(path.join(tmpdir(), 'tripwire-declarations-'));

try {
  const library = path.join(distribution, 'index.js');

  await writeFile(
    path.join(consumerRoot, 'consumer.ts'),
    [
      `import { allow, ask, decide, decideBash, deny, getDefaultConfig, loadConfig, loadConfigResult, mergeWithDefaults, warn } from ${JSON.stringify(library)};`,
      `import type { Config, ConfigLoad, Decision, HookEvent, ResolvedConfig } from ${JSON.stringify(library)};`,
      'export const decision: Decision = allow("consumer");',
      'export const kinds: readonly Decision["kind"][] = [ask("a", "b").kind, warn("a", "b").kind, deny("a", "b").kind];',
      'export type Surface = readonly [HookEvent, Config, ConfigLoad, ResolvedConfig];',
      'export const functions = [decide, decideBash, getDefaultConfig, loadConfig, loadConfigResult, mergeWithDefaults];',
      '',
    ].join('\n'),
  );

  await writeFile(
    path.join(consumerRoot, 'tsconfig.json'),
    JSON.stringify({
      compilerOptions: {
        lib: ['ESNext', 'DOM'],
        module: 'ESNext',
        moduleResolution: 'bundler',
        noEmit: true,
        skipLibCheck: false,
        strict: true,
        target: 'ESNext',
        types: [],
      },
      files: ['consumer.ts'],
    }),
  );

  const typescript = path.join(projectRoot, 'node_modules', '.bin', 'tsc');
  await access(typescript, constants.X_OK);

  const result = Bun.spawnSync([typescript, '--project', consumerRoot], {
    stderr: 'pipe',
    stdout: 'pipe',
  });

  if (result.exitCode !== 0) {
    fail(`index.d.ts does not typecheck for a consumer:\n${result.stdout.toString()}`);
  }
} finally {
  await rm(consumerRoot, { force: true, recursive: true });
}

process.stdout.write(
  `Built package: ${expectedFiles.length} files, standalone launchers, declared imports only, declarations typecheck.\n`,
);
