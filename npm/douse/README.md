# Douse

Douse is a local differential supply-chain security gate for npm packages and MCP servers. This package installs the native Douse command-line application.

```bash
npm install --global @akhilkinnera/douse
douse version
```

The package bundles the verified GoReleaser binaries for Linux x64/arm64, macOS x64/arm64, and Windows x64 (which Windows 11 on Arm runs under emulation). Installation does not run a postinstall script or download a binary at install time. Before every execution, the launcher verifies the bundled binary's SHA-256 digest against `vendor/manifest.json`.

See the [Douse repository](https://github.com/akhilkinnera01/douse) for documentation, source code, and security policy.
