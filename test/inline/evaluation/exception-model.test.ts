import * as bunTest from 'bun:test';

import { analyzeCode } from '../../../src/lib/code/analyze';

const destinations = ['/tmp', '/', '/tmp/example'];

const choices = destinations.flatMap((target) => [
  { target, branch: false },
  { target, branch: true },
]);

type Move = (typeof choices)[number];

// This oracle keeps explicit sets. The implementation joins abstract values
// and observes writes in nested scopes as it evaluates each statement.
const reference = (moves: readonly Move[]) => {
  let live = new Set(['/tmp']);
  const reached = new Set(live);

  for (const move of moves) {
    if (!move.branch) {
      live = new Set();
    }

    live.add(move.target);
    reached.add(move.target);
  }

  return { live, reached };
};

const python = (moves: readonly Move[]) => {
  const body = moves
    .map(({ target, branch }) => ` ${branch ? 'if os.getenv("CI"): ' : ''}os.chdir("${target}")`)
    .join('\n');

  return `import os
try:
${body}
 open("normal")
except Exception:
 open("handler")
finally:
 open("final")
`;
};

const javascript = (moves: readonly Move[]) => {
  const body = moves
    .map(
      ({ target, branch }) => `${branch ? 'if(process.argv[9]) ' : ''}process.chdir("${target}");`,
    )
    .join('\n');

  return `const fs=require("fs");
try {
${body}
 fs.readFileSync("normal");
} catch {
 fs.readFileSync("handler");
} finally {
 fs.readFileSync("final");
}`;
};

for (const language of ['python', 'javascript'] as const) {
  bunTest.test(
    `${language} checks every prefix and keeps successful directory changes precise`,
    () => {
      let checked = 0;

      for (const first of choices) {
        for (const second of choices) {
          for (const third of choices) {
            const moves = [first, second, third];
            const source = language === 'python' ? python(moves) : javascript(moves);
            const { live, reached } = reference(moves);
            const report = analyzeCode(language, source, [], '/tmp');

            const locations = (name: string) =>
              new Set(
                report.operations.flatMap((op) =>
                  op.kind === 'read' && op.path === name ? [op.cwd] : [],
                ),
              );

            bunTest.expect(report.gap, source).toBeNull();
            bunTest.expect(locations('normal'), source).toEqual(live);
            bunTest.expect(locations('handler'), source).toEqual(reached);
            bunTest.expect(locations('final'), source).toEqual(reached);
            checked += 1;
          }
        }
      }

      bunTest.expect(checked).toBe(216);
    },
  );
}
