# Working on aws-cognito-kit

A public repository: no account id, domain, pool id or credential of any real deployment belongs
in it. Examples use `example.com`, `us-east-1_EXAMPLE` and account `111111111111`.

## Before you finish

```sh
scripts/check           # types, unit tests, synth assertions, both verifiers, the cross-check
npm run test:browser    # only if you touched packages/web/styles.css, src/ui or examples/web
```

Scope a quick run while working: `npx vitest run tests/core` in `packages/web`,
`uv run pytest -q` in `python`, `GOWORK=off go test ./go/...`.

## Rules that are load-bearing

- **The two verifiers answer alike.** A change to what the Go or Python verifier refuses, or to
  a code, goes in both, and in `python/tests/vectors.py`, which `scripts/cross-check` runs
  against both.
- **Only definite evidence signs a user out.** `isSessionEnded` in
  `packages/web/src/core/errors.ts` lists the Cognito errors that end a session. Anything else
  is "cannot tell".
- **The stylesheet touches nothing outside `.ack-`**, and `docs/styling.md` lists every public
  variable: `packages/web/tests/styles.test.ts` fails when either stops being true.
- **A stand-in is never called Cognito.** Tests against the in-memory backend, the stubbed HTTP
  API or a local signing key say so (docs/testing.md).
- **Nothing is published** to npm, PyPI or as a GitHub release without the owner's say-so.

Comments say why, in a sentence or two. TypeScript is 2-space, Python is 2-space (`ruff format`),
Go is `gofmt`.
