import * as bunTest from 'bun:test';
import { homedir } from 'node:os';
import path from 'node:path';

import { decide } from '../../src/dispatch';

const kind = (tool: string, toolInput: unknown): string =>
  decide({ hook_event_name: 'PreToolUse', tool_name: tool, tool_input: toolInput, cwd: '/tmp' })
    .kind;

const zshrc = path.join(homedir(), '.zshrc');

bunTest.describe('MultiEdit routing', () => {
  bunTest.test('denies a MultiEdit that edits a protected file', () => {
    bunTest
      .expect(
        kind('MultiEdit', { file_path: zshrc, edits: [{ old_string: 'a', new_string: 'b' }] }),
      )
      .toBe('deny');
  });

  bunTest.test('denies a tilde path in a MultiEdit', () => {
    bunTest
      .expect(
        kind('MultiEdit', { file_path: '~/.zshrc', edits: [{ old_string: 'a', new_string: 'b' }] }),
      )
      .toBe('deny');
  });

  bunTest.test('denies a protected path that only an edits[] entry names', () => {
    bunTest
      .expect(
        kind('MultiEdit', {
          file_path: '/tmp/ok.txt',
          edits: [{ file_path: '/tmp/work/.env', old_string: 'a', new_string: 'b' }],
        }),
      )
      .toBe('deny');
  });

  bunTest.test('denies any tool input that carries a protected file_path', () => {
    bunTest.expect(kind('SomeEditor', { file_path: '/tmp/work/.env', patch: 'x' })).toBe('deny');
  });

  bunTest.test('warns on lazy code inside an edits[] entry', () => {
    bunTest
      .expect(
        kind('MultiEdit', {
          file_path: '/tmp/work/app.ts',
          edits: [{ old_string: 'a', new_string: '// TODO: finish this later' }],
        }),
      )
      .toBe('warn');
  });

  bunTest.test('allows a MultiEdit on an ordinary file', () => {
    bunTest
      .expect(
        kind('MultiEdit', {
          file_path: '/tmp/work/app.ts',
          edits: [{ old_string: 'a', new_string: 'b' }],
        }),
      )
      .toBe('allow');
  });

  bunTest.test('keeps the Edit and Write shapes protected', () => {
    bunTest
      .expect(kind('Edit', { file_path: '/tmp/work/.env', old_string: 'a', new_string: 'b' }))
      .toBe('deny');
    bunTest.expect(kind('Write', { file_path: '/tmp/work/.env', content: 'x' })).toBe('deny');
  });
});

bunTest.describe('NotebookEdit routing', () => {
  bunTest.test('denies a notebook path under a protected directory', () => {
    bunTest
      .expect(
        kind('NotebookEdit', {
          notebook_path: '/tmp/work/.ssh/n.ipynb',
          new_source: 'x',
          cell_id: 'c1',
        }),
      )
      .toBe('deny');
  });

  bunTest.test('allows an ordinary notebook', () => {
    bunTest
      .expect(kind('NotebookEdit', { notebook_path: '/tmp/work/n.ipynb', new_source: 'x' }))
      .toBe('allow');
  });
});

const patch = (...lines: string[]): { input: string } => ({
  input: ['*** Begin Patch', ...lines, '*** End Patch'].join('\n'),
});

bunTest.describe('apply_patch routing', () => {
  bunTest.test.each([
    ['Update File', '*** Update File: /tmp/work/.env\n@@\n-a\n+b'],
    ['Add File', '*** Add File: /tmp/work/.env\n+X=1'],
    ['Delete File', '*** Delete File: /tmp/work/.env'],
    ['Move to', '*** Update File: /tmp/work/a.txt\n*** Move to: /tmp/work/.env\n@@\n-a\n+b'],
  ])('denies %s on a protected path', (_name, body) => {
    bunTest.expect(kind('apply_patch', patch(body))).toBe('deny');
  });

  bunTest.test('denies a protected path in the second file of a patch', () => {
    bunTest
      .expect(
        kind(
          'apply_patch',
          patch('*** Add File: /tmp/work/a.txt', '+x', '*** Add File: /tmp/work/.env', '+y'),
        ),
      )
      .toBe('deny');
  });

  bunTest.test('denies a patch passed as a bare string', () => {
    bunTest
      .expect(kind('apply_patch', patch('*** Delete File: /tmp/work/.env').input))
      .toBe('deny');
  });

  bunTest.test('allows a patch on ordinary files', () => {
    bunTest
      .expect(kind('apply_patch', patch('*** Update File: /tmp/work/a.txt', '@@', '-a', '+b')))
      .toBe('allow');
  });
});
