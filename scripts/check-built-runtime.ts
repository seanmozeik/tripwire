// Imports the built library and asserts its public surface. The build runs this file under Bun
// and under Node, so it must stay free of runtime-specific APIs.
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const expectedExports = [
  'allow',
  'ask',
  'decide',
  'decideBash',
  'deny',
  'getDefaultConfig',
  'loadConfig',
  'loadConfigResult',
  'mergeWithDefaults',
  'warn',
];

const runtimeName = 'bun' in process.versions ? 'bun' : 'node';

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null;

const isFunction = (value: unknown): value is (...arguments_: unknown[]) => unknown =>
  typeof value === 'function';

const decisionKind = (value: unknown): unknown => (isRecord(value) ? value['kind'] : undefined);

const event = (command: string): Record<string, unknown> => ({
  cwd: '/',
  hook_event_name: 'PreToolUse',
  session_id: 'built-runtime-check',
  tool_input: { command },
  tool_name: 'Bash',
});

const distribution = path.resolve(process.argv[2] ?? path.join(import.meta.dirname, '..', 'dist'));
const specifier = pathToFileURL(path.join(distribution, 'index.js')).href;
const library: unknown = await import(specifier);

if (!isRecord(library)) {
  throw new TypeError('The built library is not a module namespace.');
}

const actualExports = Object.keys(library).toSorted();

if (JSON.stringify(actualExports) !== JSON.stringify(expectedExports)) {
  throw new Error(
    `The built library exports [${actualExports.join(', ')}], expected [${expectedExports.join(', ')}].`,
  );
}

for (const name of expectedExports) {
  if (!isFunction(library[name])) {
    throw new TypeError(`The built library export ${name} is not a function.`);
  }
}

const { decide } = library;

if (!isFunction(decide)) {
  throw new TypeError('The built library does not export decide.');
}

if (decisionKind(decide(event('printf safe'))) !== 'allow') {
  throw new Error('The built library did not allow a safe command.');
}

if (decisionKind(decide(event('rm -rf /'))) !== 'deny') {
  throw new Error('The built library did not deny a destructive command.');
}

process.stdout.write(
  `Built runtime: ${actualExports.length} exports load and decide under ${runtimeName}.\n`,
);
