import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';
import { analyzeCode } from '../../../src/lib/code/analyze';
import type { CodeLanguage } from '../../../src/lib/code/types';

const python = [
  'import os\ntry:\n os.chdir("/")\n raise ValueError()\nexcept ValueError:\n os.remove("sample.txt")',
  'import os\ntry:\n os.chdir("/")\n open("maybe.txt").read()\n os.chdir("/tmp")\nexcept Exception:\n os.remove("sample.txt")',
  'import os\ndef move(): os.chdir("/")\ntry:\n move()\n os.chdir("/tmp")\nfinally:\n os.remove("sample.txt")',
  'import os\np="/tmp/note"\ndef change():\n global p\n p="/note"\ntry:\n change()\n p="/tmp/note"\nexcept Exception:\n os.remove(p)',
  'import os\ntry:\n print(1)\nexcept Exception:\n os.chdir("/")\n os.chdir("/tmp")\nfinally:\n os.remove("note")',
  'import os\ntry:\n try:\n  os.chdir("/")\n  os.chdir("/tmp")\n finally:\n  print(1)\nexcept Exception:\n os.remove("note")',
];

const javascript = [
  'try { process.chdir("/"); JSON.parse("{}"); process.chdir("/tmp") } catch (e) { require("fs").unlinkSync("note") }',
  'function move(){process.chdir("/")} try { move();process.chdir("/tmp") } finally { require("fs").unlinkSync("note") }',
  'let p="/tmp/note";function change(){p="/note"} try{change();p="/tmp/note"} catch { require("fs").unlinkSync(p) }',
  'try {JSON.parse("{}")}catch(e){process.chdir("/");process.chdir("/tmp")}finally{require("fs").unlinkSync("note")}',
];

const check = (tool: string, code: string) =>
  decide({ hook_event_name: 'PreToolUse', tool_name: tool, tool_input: { code }, cwd: '/tmp' });

for (const [language, examples] of [
  ['python', python],
  ['javascript', javascript],
] satisfies [CodeLanguage, string[]][]) {
  bunTest.test.each(examples)(`${language} exceptions check every preceding state %#`, (source) => {
    const safe = source.replaceAll('"/"', '"/tmp"').replaceAll('"/note"', '"/tmp/other"');
    const allowed = check(language, safe);
    bunTest.expect(allowed.kind, allowed.message).toBe('allow');
    const result = check(language, source);
    bunTest.expect(result.kind, result.message).toBe('deny');
  });
}

bunTest.test(
  'exceptions preserve the precise success path and the full set of exceptional paths',
  () => {
    const source =
      'import os\ntry:\n os.chdir("/")\n os.chdir("/tmp")\nexcept Exception:\n open("during").read()\nelse:\n open("success").read()';

    const report = analyzeCode('python', source, [], '/tmp');

    const locations = (target: string) =>
      new Set(
        report.operations.flatMap((op) =>
          op.kind === 'read' && op.path === target ? [op.cwd] : [],
        ),
      );

    bunTest.expect(report.gap).toBeNull();
    bunTest.expect(locations('during')).toEqual(new Set(['/', '/tmp']));
    bunTest.expect(locations('success')).toEqual(new Set(['/tmp']));
  },
);
