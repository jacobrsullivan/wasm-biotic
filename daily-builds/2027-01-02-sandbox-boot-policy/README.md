# Daily Wasm-Biotic Build — 2027-01-02 (`sandbox-boot-policy`)

- **Inspired By:** [unkernel](https://simonwillison.net/2026/Dec/31/unkernel/)
- **WIT Package:** `biotic:sandbox-boot-policy@1.0.0`
- **Wasm Bytes:** `285` B (`0` `rustc`)
- **Wasm SHA-256:** `sha256:1b6282d91e17924c4bffbe5dc3adbdf811e4af32a7f46492093596e7f5b9cb56`
- **Zero-Network Replay:** `True`

## Plain-English Summary

This component checks if a request to start a disposable WebAssembly sandbox stays within strict memory and runtime limits, and ensures network access is denied by default unless specifically allowed. It enforces that sandboxes start offline, with capped memory and execution time, and only permit network access if the request is tightly bounded.

## Offline Verification

```bash
wasm-tools component wit daily-builds/2027-01-02-sandbox-boot-policy/world.wit
```
