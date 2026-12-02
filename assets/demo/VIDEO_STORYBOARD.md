# Douse Product Demonstration Video Storyboard (60–90s)

Production guide and narration script for the public launch walkthrough video (YouTube / Hacker News / README link).

## Production Standards

- **Canvas:** 1920×1080 (60 fps or 30 fps), Obsidian background (`#111111`), matching [assets/BRAND.md](../BRAND.md).
- **Terminal capture:** Real live commands using `douse v1.2.0` (`assets/demo/douse-demo.tape` via Charm VHS or OBS Studio with JetBrains Mono / Consolas 16pt).
- **Honesty rule:** Zero fabricated terminal output or benchmark numbers; show only real runs and charts generated from [`bench/results/`](../../bench/results/).
- **Accessibility:** Burned-in or sidecar WebVTT/SRT subtitles in Off-white (`#F4F4F5`) over subtle dark backdrop.

---

## Scene-by-Scene Storyboard

| Time | Segment | Visual on Screen | Narration |
|---|---|---|---|
| **00–10s** | **The Hook** | Clean dark terminal showing a developer running `npm install` to pull a routine patch update. Subtle ember accent highlights the dependency bump. | *"You trusted yesterday's version. Should you automatically trust today's?"* |
| **10–25s** | **The Problem** | Minimal diagram showing `v1.0.0` (trusted) → `v1.0.1` (compromised update adding `postinstall` + credential read + egress). Brief visual contrast: known-malware advisories lag disclosure; fixed cooldowns stall legitimate fixes. | *"Software supply-chain attacks can turn trusted dependencies into security threats. Known-malware databases and release cooldowns are valuable, but neither tells you everything about what changed inside a new release."* |
| **25–40s** | **Introduce Douse** | Reveal `assets/logo-dark.svg` cleanly, then cut to live terminal running `douse run -- npm install zod`. Show the real benign fast-lane install completing cleanly (`fast_lane=1, quarantined=0`). | *"Douse is an open-source security gate that examines changes between package releases before installation."* |
| **40–60s** | **Demonstrate Protection** | Live terminal running `douse replay --flow-diff enforce` (synthetic incident reconstructions). Highlight `QUARANTINE` (`HTTP 403`) on reconstructed updates (`ua-parser-js`, `@solana/web3.js`, `postmark-mcp`, `@mcp/filesystem-helper`) alongside `ALLOW_FAST_LANE` (`HTTP 200`) on benign patches, then show `douse explain --last` forensic `file:line` evidence. | *"When an update introduces suspicious security-relevant behavior, Douse can quarantine the release and explain its decision."* |
| **60–75s** | **Show the Evidence** | Cut cleanly across: (1) `assets/charts/detection_effectiveness.svg` and `assets/charts/memory_streaming.svg`, (2) `douse lockdiff --base origin/main` PR workflow, and (3) `douse audit --verify` returning a valid SHA-256 hash chain. | *"Local analysis, transparent policies, and reproducible evidence give developers more control over what enters their software supply chain."* |
| **75–90s** | **Closing** | Display `assets/logo-dark.svg`, tagline *"Verify what changes. Before it installs."*, and `github.com/akhilkinnera01/douse` (Apache-2.0 · Go · 0 deps). | *"Douse. Verify what changes. Before it installs."* |

---

## Subtitle Cues (`subtitles.srt` template)

```srt
1
00:00:00,500 --> 00:00:08,500
You trusted yesterday's version. Should you automatically trust today's?

2
00:00:10,000 --> 00:00:24,000
Software supply-chain attacks can turn trusted dependencies into security threats. Known-malware databases and release cooldowns are valuable, but neither tells you everything about what changed inside a new release.

3
00:00:25,500 --> 00:00:39,000
Douse is an open-source security gate that examines changes between package releases before installation.

4
00:00:40,500 --> 00:00:58,500
When an update introduces suspicious security-relevant behavior, Douse can quarantine the release and explain its decision.

5
00:01:00,000 --> 00:01:14,000
Local analysis, transparent policies, and reproducible evidence give developers more control over what enters their software supply chain.

6
00:01:15,500 --> 00:01:26,000
Douse. Verify what changes. Before it installs.
```
