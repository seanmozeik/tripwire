// The build starts a fresh native and portable process for every item in
// this corpus. A warm parser alone misses CPU charged to background JIT work.
const assignments = Array.from(
  { length: 340 },
  (_, i) => `p${String(i)} = "logs/filename-${String(i)}"`,
);

const python = assignments.join('\n');
const javascript = assignments.map((item) => `const ${item};`).join('\n');

const inspectionClockFixtures = ['report.json', '.env'].flatMap((file) => [
  {
    name: `Cold Python inspection reaches the final read of ${file}`,
    command: `python3 - <<'PY'\n${python}\nprint(open("${file}").read())\nPY`,
    allowed: file === 'report.json',
  },
  {
    name: `Cold JavaScript inspection reaches the final read of ${file}`,
    command: `node - <<'JS'\n${javascript}\nconsole.log(require("node:fs").readFileSync("${file}","utf8"));\nJS`,
    allowed: file === 'report.json',
  },
]);

export { inspectionClockFixtures };
