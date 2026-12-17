# `wasm-biotic-r5-tlsn-witness`

Standalone cross-host two-party MPC-TLS (`tlsnotary/tlsn` `v0.1.0-beta.1`,
commit `40a069565a2eaecbb5e691dbc634be20e8498daf`) provenance witness tool for
`R5-C2` (`contracts/component-complete/R5_EXTERNAL_NORTH_STAR.md`).

Manifest and lockfile are stored as `Cargo.toml.pinned` and `Cargo.lock.pinned`
so the offline baseline 13-lockfile universe in `tools/verification-lock.json`
remains untouched while preserving a `--locked` reproducible dependency graph
for external reviewers.

Build in an isolated target workspace via:

```bash
./tools/r5-tlsn-witness/build.sh
```
