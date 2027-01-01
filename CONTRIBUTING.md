# Contributing to On7s CLI

Thank you for your interest in contributing to `@on7s/cli`!

## Guidelines

- **Keep it read-only:** never add code that modifies resources or permissions at any provider.
- **No secret collection:** never store, log, or upload API-key values, key hints, or MCP environment values.
- **Minimal dependencies:** the CLI currently has a single runtime dependency (`yaml`). Discuss any new dependency in an issue before opening a PR.
- **Focused PRs:** keep changes small, clear, and scoped to one fix, collector, or improvement.

## Checks Before Opening a PR

Requires Node.js 20 or newer:

```bash
npm ci --ignore-scripts
for f in $(find src -name '*.js' | sort); do node --check "$f"; done
```

## License

By contributing, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
