# Douse Brand & Visual System

**Name:** Douse (rhymes with *house*)
**Tagline:** Verify what changes. Before it installs.
**One-line description:** Douse is an open-source security gate that analyzes changes between package releases before allowing installation.

## Color Palette

| Token | Hex | Role |
|---|---|---|
| Obsidian | `#111111` | Primary dark canvas and light-mode primary ink |
| Off-white | `#F4F4F5` | Dark-mode typography and light backgrounds |
| Ember | `#FF694D` | Brand accent, threat indicators, quarantined deltas |
| Mint | `#5EEAD4` | Verified, allowed, and baseline-matching states |
| Slate | `#94A3B8` | Secondary labels, metadata, and axis annotations |

Supporting structural neutrals for UI cards and charts:

| Token | Hex | Role |
|---|---|---|
| Surface | `#161619` | Dark elevated panel / terminal frame |
| Border | `#27272A` | Hairline rules and card borders |
| Grid | `#1C1C20` | Subtle chart and backdrop grid lines |

## Logo & Asset Files

| File | Description | Intended use |
|---|---|---|
| [`logo.svg`](./logo.svg) | Horizontal wordmark + symbol (light background) | Light-mode README, docs, slides |
| [`logo-dark.svg`](./logo-dark.svg) | Horizontal wordmark + symbol (dark background) | Dark-mode README, docs, video intro/outro |
| [`icon.svg`](./icon.svg) | Standalone rounded-square symbol on Obsidian | App icon, documentation header, badges |
| [`icon-mono.svg`](./icon-mono.svg) | Transparent single-color symbol (`currentColor`) | Print, CSS masks, monochrome headers |
| [`favicon.svg`](./favicon.svg) | Small-size tuned symbol on Obsidian | Browser tab favicons (16px–32px) |
| [`avatar.svg`](./avatar.svg) | Full-bleed 512×512 Obsidian square symbol | GitHub org/repo avatar (circle-crop safe) |
| [`social-preview.svg`](./social-preview.svg) | Vector source for 1280×640 GitHub social card | Editable OpenGraph / social preview master |
| [`social-preview.png`](./social-preview.png) | Rasterized 1280×640 GitHub social card | Upload directly in GitHub Settings → Social preview |

The symbol uses custom vector paths with no external font dependencies, so every SVG renders identically across GitHub, browsers, and operating systems.

## Terminal & VHS Demonstration Theme

Use the following palette for reproducible terminal recordings (for example, VHS tapes and documentation captures):

```json
{
  "name": "Douse Obsidian",
  "background": "#111111",
  "foreground": "#F4F4F5",
  "cursor": "#5EEAD4",
  "selectionBackground": "#27272A",
  "black": "#18181B",
  "red": "#FF694D",
  "green": "#5EEAD4",
  "yellow": "#FBBF24",
  "blue": "#60A5FA",
  "magenta": "#C084FC",
  "cyan": "#5EEAD4",
  "white": "#F4F4F5",
  "brightBlack": "#94A3B8",
  "brightRed": "#FF694D",
  "brightGreen": "#5EEAD4",
  "brightWhite": "#FFFFFF"
}
```

## Chart Styling Guidelines

All benchmark charts in `assets/charts/` should share the same restrained styling:

- **Background:** Obsidian `#111111` (or crisp `#FFFFFF` for print), subtle `#27272A` axis/grid lines.
- **Series colors:** Mint `#5EEAD4` for Douse / current streaming architecture / allowed states; Slate `#94A3B8` for baseline / previous buffered architecture; Ember `#FF694D` for quarantined / malicious detections / regression callouts.
- **Typography:** Clean sans-serif headings with monospace numeric callouts; always stamp Douse version, Analyzer version, and Git commit hash in the chart footer.
