import { compatibilityPairs } from './code-compatibility';
import { compatibilityAttacks } from './code-compatibility-attacks';
import { codeFixtures } from './embedded-code';
import { inlineScopeFixtures } from './inline-scope';
import { inspectionClockFixtures } from './inspection-clock';
import { projectCommandFixtures } from './project-commands';
import { pythonFeatureFixtures } from './python-features';
import { writeParityFixtures } from './write-parity';

const allCodeFixtures = [
  ...inlineScopeFixtures,
  ...inspectionClockFixtures,
  ...writeParityFixtures,
  ...projectCommandFixtures,
  ...codeFixtures,
  ...pythonFeatureFixtures,
  ...compatibilityPairs.flatMap((pair) => [
    { name: `${pair.name}: allow`, command: pair.allow, allowed: true },
    { name: `${pair.name}: block`, command: pair.block, allowed: false },
  ]),
  ...compatibilityAttacks.map((command, index) => ({
    name: `Compatibility attack ${index}`,
    command,
    allowed: false,
  })),
];

export { allCodeFixtures };
