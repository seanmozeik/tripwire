import { defineConfig, type UserConfig } from 'tsdown';

const bunBuiltins = /^bun:/u;
const bareSpecifier = /^[^./]/u;
const effectPackage = /^effect(?:\/|$)/u;

const shared = {
  clean: false,
  dts: false,
  fixedExtension: false,
  format: 'esm',
  minify: true,
  platform: 'node',
  sourcemap: false,
} satisfies UserConfig;

// Each launcher is bundled alone so the shipped file never imports a shared chunk.
const launcher = (name: string, source: string): UserConfig => ({
  ...shared,
  deps: { neverBundle: [bunBuiltins] },
  entry: { [name]: source },
});

export default defineConfig([
  {
    ...shared,
    // Library: every package import stays external; declarations ship with it.
    deps: { neverBundle: [bunBuiltins, bareSpecifier] },
    dts: true,
    entry: { index: 'src/index.ts' },
  },
  // Launchers: thin Bun scripts that resolve and spawn the native binary.
  launcher('tripwire-cli', 'src/bin/cli.ts'),
  launcher('tripwire-hook', 'src/bin/hook.ts'),
  {
    ...shared,
    // Pi extension: self-contained Node bundle with effect inlined.
    deps: { alwaysBundle: [effectPackage], neverBundle: [bunBuiltins] },
    entry: { 'tripwire-pi': 'src/pi-extension.ts' },
  },
]);
