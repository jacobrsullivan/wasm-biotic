# Daily Wasm-Biotic Build — 2027-01-01 (`session-mail-guard`)

- **Inspired By:** [Escaping the Lean web editor's sandbox](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/)
- **WIT Package:** `biotic:session-mail-guard@1.0.0`
- **Wasm Bytes:** `139` B (`0` `rustc`)
- **Wasm SHA-256:** `sha256:a1f944d23a76c691a363a5a41311d222adf9c9208b63532159342192ef7d8f5a`
- **Zero-Network Replay:** `True`

## Plain-English Summary

This component checks if a message can be delivered between two sessions. It only allows delivery if the sender and receiver are the same session, or if a special sealed channel token is present. It also enforces a maximum payload size. This prevents accidental or malicious cross-session message leaks, similar to the Lean web editor sandbox escape.

## Offline Verification

```bash
wasm-tools component wit daily-builds/2027-01-01-session-mail-guard/world.wit
```
