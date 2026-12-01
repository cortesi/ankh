# Contributing to Ankh

Ankh is the shared identity layer consumed by `../restless` and `../verber-mono/verber-web`.
It is developed greenfield: there are no backwards-compatibility constraints, but
both leaf products build against Ankh today, so changes must keep them working.

## Sibling checkout layout

Ankh, Restless, and verber-mono are developed as sibling checkouts. Verber Web is a
project of verber-mono:

```text
../ankh
../restless
../verber-mono/verber-web
```

The leaves consume Ankh through Cargo `path` dependencies and frontend `file:`
dependencies, so this layout is required for development. See `docs/contracts.md`
for the authoritative shared-surface contract.

## Local gates

Testing is local-only; there is no CI. `ncode` and `cargo xtask` provide the local gates:

```sh
cargo xtask db start    # start the local Postgres used by integration tests
ncode tidy              # Rust + frontend formatting and lints
ncode test              # Rust tests (auto-starts Postgres) + frontend smoke tests
cargo xtask demo --seed # run the full stack locally with seeded demo identities
```

`cargo nextest` is required for `ncode test`
(`cargo install cargo-nextest --locked`). See `DEV.md` for more.

## Changing a surface the leaves consume

Most Ankh crates and the `@ankh/*` frontend packages are consumed by both leaves,
so a change to any of them is a breaking change. When you change a consumed
surface:

1. Update `../restless` and `../verber-mono/verber-web` in the same change.
2. Remember that `ankh-types` DTO changes force each leaf to regenerate its
   checked-in `generated.d.ts` (the leaves prepend Ankh's shared declarations to
   their own product declarations); `ncode tidy` in each leaf checks this.
3. Run `cargo xtask check-siblings` from Ankh before committing. It runs each
   present leaf's own `ncode tidy` and `ncode test` gates against the
   current Ankh working tree, and skips a leaf cleanly if it is not checked out.

Purely additive changes (new crates, new tests, new xtask subcommands, docs) do
not require leaf edits.
