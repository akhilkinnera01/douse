# Defect found in a Douse pilot

Copy this into a new issue in the Douse repository for each defect a pilot or rehearsal finds, then link the issue from the project's outcome. Reproduce with public packages, or with the stub registry in `scripts/pilot/stub-registry.mjs` for anything that needs a private registry, never with a participant's private packages or registry. Before filing, run every pasted record or log through `node scripts/pilot/pilot.mjs check` or `redact`.

---

**Title:** `<what goes wrong, in plain words>` (for example "douse start writes its loopback address into new lockfile entries")

**Found in:** pilot `<label>` / rehearsal, disruption code `<D1 to D8>`, severity blocking / costly / cosmetic

**Douse version:** `<douse version>` (binary SHA-256 `<first 12 hex digits>`), branches: `<none or list>`

**Environment:** `<OS and architecture>`, Node.js `<version>`, npm or pnpm `<version>`, CI: none / GitHub Actions

**What happened**

`<Two or three sentences. Say what the team was doing (introducing, daily install, CI, removal), what they expected and what they got.>`

**How to reproduce**

```bash
# Public packages or the stub registry only; no tokens, private hosts or user paths.
```

**Evidence**

`<The relevant part of a redacted record: the phase, its exit code, the lockfile or residue counts, the run summary fields. Link the full record if the participant agreed to share it.>`

**Effect on the pilot**

`<What it cost: time lost, the workaround used, whether the team stopped.>`

**Suggested direction (optional)**

`<A fix or a documentation change, if one is clear. Leave it out if not.>`
