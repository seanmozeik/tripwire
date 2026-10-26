import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

const config = {
  shell: {
    executionCarrierAliases: [
      { command: ['just', 'tailnet', 'ssh'], equivalentTo: 'ssh' as const },
    ],
  },
};

const cwd = '/private/tmp';
const python = 'python3 -I -c "print(1)"';

bunTest.describe('per-invocation shell execution context', () => {
  bunTest.test.each([
    `${python}; just --version`,
    `just --version; ${python}`,
    `${python}; just tailnet --help`,
    `${python}; env -C /private/tmp echo ok`,
    `env -C /private/tmp echo ok; ${python}`,
    `${python}; env NODE_OPTIONS=--require=./payload.js echo ok`,
    `env NODE_OPTIONS=--require=./payload.js echo ok; ${python}`,
    `${python}; export PYTHONPATH=/untrusted`,
    `${python}; ssh host git status`,
    `ssh host git status; ${python}`,
    `${python}; just tailnet ssh host git status`,
  ])('keeps an unrelated local interpreter inspectable: %s', (command) => {
    const decision = decideBash(command, config, { cwd });
    bunTest.expect(decision.kind, decision.message).toBe('allow');
  });

  bunTest.test.each([
    `ssh host '${python}'`,
    `just tailnet ssh host '${python}'`,
    `env -C /private/tmp ${python}`,
    `chroot / ${python}`,
    `sudo -D /private/tmp ${python}`,
    `env PYTHONPATH=/untrusted ${python}`,
    `PYTHONPATH=/untrusted ${python}`,
    `export PYTHONPATH=/untrusted; ${python}`,
    `if test -f /tmp/flag; then export PYTHONPATH=/untrusted; fi; ${python}`,
    `printf '%s' '${python}' | ssh host bash -s`,
  ])('keeps the affected interpreter context unverified: %s', (command) => {
    bunTest.expect(decideBash(command, config, { cwd }).kind).toBe('deny');
  });
});
