import * as bunTest from 'bun:test';

import { decideBash } from '../src/dispatch';

// From an Astra search refusal at 2026-09-10T23:41:18Z (11 September local).
// All commands are inert policy input. No GitHub requests are sent.
bunTest.test.each([
  "gh api --method GET search/issues -f q='repo:example/project status' -f sort=updated -f per_page=20",
  'gh api search/issues -f q=sample --method=GET',
  'gh api -XGET search/issues -F per_page=20',
  'gh api -X=GET search/issues -Fper_page=20',
  'gh api search/issues --method POST --method GET -f q=sample',
  "gh api repos/example/project --jq '.name'",
])('allows read request: %s', (command) => {
  bunTest.expect(decideBash(command, {}, { cwd: '/tripwire-policy-fixture' }).kind).toBe('allow');
});

bunTest.test.each([
  'gh api search/issues -f q=sample',
  'gh api search/issues -fq=sample',
  'gh api repos/example/project -XDELETE',
  'gh api repos/example/project -XGET -XDELETE',
  'gh api repos/example/project --method=GET --method=PATCH',
  'gh api search/issues -f --method=GET',
  'gh api search/issues --header --method=GET -f q=sample',
  'gh api repos/example/project --input body.json',
  'gh api --method GET search/issues --input body.json',
  'gh api --method GET search/issues -F query=@.env',
  'gh api --method GET search/issues --field=query=@-',
  "gh api graphql --method GET -f 'query=mutation { placeholder }'",
  'gh api repos/example/project --method "$METHOD"',
  'gh api search/issues --unknown=GET -f q=sample',
])('preserves mutation review: %s', (command) => {
  bunTest.expect(decideBash(command, {}, { cwd: '/tripwire-policy-fixture' }).kind).toBe('deny');
});

const readQuery = 'query($n:Int!){repository(owner:"o",name:"r"){pullRequest(number:$n){number}}}';

bunTest.test.each([
  `gh api graphql -F n=3596 -f q='${readQuery}'`,
  `gh api graphql -F n=3596 -f query='${readQuery}'`,
  "gh api graphql -f query='{ viewer { login } }'",
  'gh api graphql -F n=1 -f q="query { viewer { login } }"',
  "gh api graphql -f q='query A { a } fragment F on T { b }'",
  "gh api graphql --method GET -f q='query { viewer { login } }'",
  'gh api graphql --method GET',
  "gh api --paginate repos/example/project/pulls --jq '.[].number'",
  "gh api repos/example/project -H 'Accept: application/vnd.github+json'",
])('allows read-only GraphQL and plain reads: %s', (command) => {
  bunTest.expect(decideBash(command, {}, { cwd: '/tripwire-policy-fixture' }).kind).toBe('allow');
});

bunTest.test.each([
  "gh api graphql -f q='query { a }' -f q='query { b }'",
  "gh api graphql -f q='query { a }' -f query='query { b }'",
  'gh api graphql -f q="query { $QUERY_BODY }"',
  'gh api graphql -f q="$(printf \'query { a }\')"',
  'gh api graphql -f q=@query.graphql',
  'gh api graphql -F q=@query.graphql',
  "gh api graphql -f q='mutation { placeholder }'",
  "gh api graphql -f q='query { a } mutation { b }'",
  "gh api graphql -f q='subscription { a }'",
  "gh api graphql -f q='query { a }' -F v=@vars.json",
  'gh api graphql -f q=\'query { a }\' -f v="$(cat vars.txt)"',
  "gh api graphql -f q='query { a }' --input body.json",
  "gh api graphql -f q='query { a }' -X POST",
  "gh api graphql -f q='query { a }' --method PATCH",
  "gh api graphql -f q='query { a }' -XDELETE",
  'gh api repos/example/project/issues -f state=open',
  "gh api repos/example/project/pulls -f q='query { a }'",
  "gh api repos/example/project -X PUT -f q='query { a }'",
])('blocks unverifiable or mutating GraphQL: %s', (command) => {
  bunTest.expect(decideBash(command, {}, { cwd: '/tripwire-policy-fixture' }).kind).toBe('deny');
});

bunTest.test.each([
  'gh api repos/example/project -o out.json',
  'gh api repos/example/project --output out.json',
])('names the unknown flag instead of claiming a mutation: %s', (command) => {
  const decision = decideBash(command, {}, { cwd: '/tripwire-policy-fixture' });

  bunTest.expect(decision.kind).toBe('deny');
  bunTest.expect(JSON.stringify(decision)).toContain('gh-api-unknown-flag');
  bunTest.expect(JSON.stringify(decision)).not.toContain('mutating HTTP method');
});

bunTest.test('unknown flag beside a mutation still reports the mutation', () => {
  const decision = decideBash(
    'gh api repos/example/project -o out.json -X DELETE',
    {},
    { cwd: '/tripwire-policy-fixture' },
  );

  bunTest.expect(JSON.stringify(decision)).toContain('gh-api-mutation');
});
