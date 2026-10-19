import * as bunTest from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';

import { decide } from '../../src/dispatch';

const root = mkdtempSync(path.join(tmpdir(), 'tripwire-project-config-'));

bunTest.afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

const writeDecision = (tool: 'Write' | 'Edit', filePath: string): string =>
  decide({
    hook_event_name: 'PreToolUse',
    tool_name: tool,
    cwd: root,
    tool_input:
      tool === 'Write'
        ? { file_path: filePath, content: 'value = 1\n' }
        : { file_path: filePath, old_string: 'a', new_string: 'b' },
  }).kind;

bunTest.describe('project-level mise and direnv files', () => {
  bunTest.test('the Write and Edit tools may change them', () => {
    for (const tool of ['Write', 'Edit'] as const) {
      for (const name of ['mise.toml', '.mise.toml', 'mise.local.toml', '.envrc']) {
        bunTest
          .expect(writeDecision(tool, path.join(root, 'project', name)), `${tool} ${name}`)
          .toBe('allow');
      }
    }
  });

  bunTest.test('shell writes to them stay denied', () => {
    for (const command of [
      `echo x > ${root}/project/mise.toml`,
      `echo x >> ${root}/project/.envrc`,
      `tee ${root}/project/.mise.toml`,
    ]) {
      bunTest
        .expect(
          decide({
            hook_event_name: 'PreToolUse',
            tool_name: 'Bash',
            cwd: root,
            tool_input: { command },
          }).kind,
          command,
        )
        .toBe('deny');
    }
  });

  bunTest.test('files outside the project level stay protected for the Write tool', () => {
    const home = homedir();

    for (const target of [
      path.join(home, '.zshrc'),
      path.join(home, '.config', 'mise', 'config.toml'),
      path.join(root, 'project', '.git', 'hooks', 'pre-commit'),
      path.join(root, 'project', '.git', 'config'),
      path.join(home, '.envrc'),
      path.join(home, 'mise.toml'),
    ]) {
      bunTest.expect(writeDecision('Write', target), target).toBe('deny');
    }
  });
});
