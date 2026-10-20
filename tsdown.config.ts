import { defineConfig, type UserConfig } from 'tsdown';

import manifest from './package.json' with { type: 'json' };

const bareSpecifier = /^[^./]/u;
const effectPackage = /^effect(?:\/|$)/u;

// The library may import only what package.json declares for consumers.
const libraryImports = [
  ...Object.keys(manifest.dependencies),
  ...Object.keys(manifest.peerDependencies),
];

const shared = {
  // The build script stages every config into one fresh directory, so no config may clean it.
  clean: false,
  dts: false,
  failOnWarn: true,
  fixedExtension: false,
  format: 'esm',
  // File names are the package contract. A hash or a shared chunk would break it.
  hash: false,
  minify: true,
  platform: 'node',
  report: { brotli: false },
  sourcemap: false,
  // Only the declaration generator emits this notice, and it stays until TypeScript 7 has a stable API.
  suppressWarnings: ['TypeScript 7.0 does not yet have a stable API'],
  // Source targets Bun 1.4 and later and the Pi hosts, so no syntax is lowered.
  target: false,
  // Declarations come from src alone; the root tsconfig also covers tests and scripts.
  tsconfig: 'tsconfig.build.json',
} satisfies UserConfig;

// Each launcher is bundled alone so the shipped file never imports a shared chunk.
// Rolldown rejects `codeSplitting: false` for several entries, so each file needs its own build.
const launcher = (name: string, source: string): UserConfig => ({
  ...shared,
  deps: { onlyBundle: [], onlyImport: [] },
  entry: { [name]: source },
});

export default defineConfig([
  {
    ...shared,
    // Library: every package import stays external; declarations ship with it.
    deps: { neverBundle: bareSpecifier, onlyBundle: [], onlyImport: libraryImports },
    dts: { generator: 'tsgo' },
    entry: { index: 'src/index.ts' },
  },
  // Launchers: thin Bun scripts that resolve and spawn the native binary.
  launcher('tripwire-cli', 'src/bin/cli.ts'),
  launcher('tripwire-hook', 'src/bin/hook.ts'),
  {
    ...shared,
    // Pi extension: self-contained Node bundle with effect inlined.
    deps: { alwaysBundle: effectPackage, onlyBundle: ['effect'], onlyImport: [] },
    entry: { 'tripwire-pi': 'src/pi-extension.ts' },
  },
]);
