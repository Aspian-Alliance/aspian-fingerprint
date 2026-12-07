# Contributing to `aspian-fingerprint`

1. **Zero runtime dependencies** — Node.js 20+ built-ins only.
2. **Never alter `aspian-dir-v1` semantics** — every change must pass all published vectors in `test/vectors.json`. Any format change requires a new versioned algorithm label (`aspian-dir-v2`).
3. Run `npm test` before submitting a PR.

Great first contributions:
- Independent verifiers in Python, Go, or Rust checked against `test/vectors.json`
- Additional edge-case OCI layout tests (multi-arch indexes, malformed descriptors)
- CLI enhancements (e.g., `--verify-digest <sha256:...>` check mode returning exit code 0/1)
