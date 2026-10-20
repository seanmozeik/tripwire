import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

// `gh api` inside a loop over IDs that a gh read command prints. The endpoint is a literal path
// head and one variable, and the method stays GET. Repositories and fields are fictional.

const decide = (command: string) =>
  decideBash(command, {}, { cwd: '/tripwire-policy-fixture', home: '/tripwire-home-fixture' });

const RUNS = "$(gh run list --json databaseId --jq '.[].databaseId')";

const allowed = (commands: readonly string[]): void => {
  for (const command of commands) {
    bunTest.expect([command, decide(command).kind]).toEqual([command, 'allow']);
  }
};

const denied = (commands: readonly string[]): void => {
  for (const command of commands) {
    bunTest.expect([command, decide(command).kind]).toEqual([command, 'deny']);
  }
};

bunTest.describe('gh api endpoint built from a loop over gh IDs', () => {
  bunTest.test('allows a literal path head and the loop variable', () => {
    allowed([
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id --jq .status; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id/jobs --paginate; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id/jobs; done`,
      `for id in ${RUNS}; do gh api "repos/example/project/actions/runs/$id"; done`,
      `for id in ${RUNS}; do gh api -X GET repos/example/project/actions/runs/$id; done`,
      "for id in $(gh pr list --json number --jq '.[].number'); do gh api repos/example/project/pulls/$id/comments; done",
      "for id in $(gh run list --workflow ci.yml --limit 20 --json databaseId --jq '.[].databaseId'); do gh api repos/example/project/actions/runs/$id; done",
      "for id in $(gh run list -R example/project -L 5 --json databaseId -q '.[] | .databaseId'); do gh api repos/example/project/actions/runs/$id; done",
      `for id in ${RUNS} 123; do gh api repos/example/project/actions/runs/$id; done`,
      'for id in 1 2 3; do gh api repos/example/project/actions/runs/$id; done',
    ]);
  });

  bunTest.test('denies a write, however the endpoint is built', () => {
    denied([
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id -X DELETE; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id --method POST; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id/cancel -XPOST; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id -f a=b; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id -F a=@file; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id --input body.json; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id -H 'X-HTTP-Method-Override: DELETE'; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id -H "Authorization: token x"; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id --hostname evil.example; done`,
    ]);
  });

  bunTest.test('denies a list that is not a plain gh listing of IDs', () => {
    denied([
      // No ID field in the filter, no filter, or text after it.
      "for id in $(gh run list --json databaseId --jq '.[]'); do gh api repos/example/project/actions/runs/$id; done",
      "for id in $(gh run list --json databaseId --jq '.[].name'); do gh api repos/example/project/actions/runs/$id; done",
      'for id in $(gh run list --json databaseId); do gh api repos/example/project/actions/runs/$id; done',
      "for id in $(gh run list --jq '.[].databaseId'); do gh api repos/example/project/actions/runs/$id; done",
      // Another command, another gh command, or more than one command.
      'for id in $(cat ids.txt); do gh api repos/example/project/actions/runs/$id; done',
      "for id in $(gh api repos/example/project/actions/runs --jq '.workflow_runs[].id'); do gh api repos/example/project/actions/runs/$id; done",
      "for id in $(gh run view 1 --json databaseId --jq '.databaseId'); do gh api repos/example/project/actions/runs/$id; done",
      "for id in $(gh run list --json databaseId --jq '.[].databaseId'; echo -X); do gh api repos/example/project/actions/runs/$id; done",
      "for id in $(gh run list --json databaseId --jq '.[].databaseId' | xargs echo -X DELETE); do gh api repos/example/project/actions/runs/$id; done",
      "for id in $(gh run list --json databaseId --jq '.[].databaseId' $EXTRA); do gh api repos/example/project/actions/runs/$id; done",
      'for id in $IDS; do gh api repos/example/project/actions/runs/$id; done',
      // A flag value or a computed filter inside the list.
      'for id in $(gh run list --json databaseId --jq "$FILTER.databaseId"); do gh api repos/example/project/actions/runs/$id; done',
      'for id in $(gh run list --json databaseId --jq \'.[].databaseId\' --repo "$R"); do gh api repos/example/project/actions/runs/$id; done',
    ]);
  });

  bunTest.test('denies an endpoint that the variable can redirect or reshape', () => {
    denied([
      // The variable is the whole endpoint, or a path head, or part of an option.
      `for id in ${RUNS}; do gh api $id; done`,
      `for id in ${RUNS}; do gh api $id/runs; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id$id; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id.json; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs/$id -X $id; done`,
      `for id in ${RUNS}; do gh api repos/example/project/actions/runs -f id=$id; done`,
      `for id in ${RUNS}; do gh api --hostname evil.example/$id repos/example/project; done`,
      // The variable was changed inside the loop.
      `for id in ${RUNS}; do id=$(echo x); gh api repos/example/project/actions/runs/$id; done`,
      `for id in ${RUNS}; do read id; gh api repos/example/project/actions/runs/$id; done`,
      // After the loop the variable holds one value of unknown origin.
      `for id in ${RUNS}; do :; done; gh api repos/example/project/actions/runs/$id`,
    ]);
  });
});
