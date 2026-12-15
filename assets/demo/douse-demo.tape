# Reproducible Charm VHS tape for Douse README terminal demonstration.
# Run with: vhs assets/demo/douse-demo.tape (requires `douse` and `npm` on PATH)

Output assets/demo.gif

Require douse
Require npm

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 13
Set Width 980
Set Height 520
Set Padding 20
Set WindowBar Colorful
Set BorderRadius 10
Set TypingSpeed 40ms
Set Framerate 24

Set Theme { "name": "Douse Obsidian", "background": "#111111", "foreground": "#F4F4F5", "cursor": "#5EEAD4", "selectionBackground": "#27272A", "black": "#18181B", "red": "#FF694D", "green": "#5EEAD4", "yellow": "#FBBF24", "blue": "#60A5FA", "magenta": "#C084FC", "cyan": "#5EEAD4", "white": "#F4F4F5", "brightBlack": "#94A3B8", "brightRed": "#FF694D", "brightGreen": "#5EEAD4", "brightWhite": "#FFFFFF" }

Hide
Type "TMPDIR=$(mktemp -d) && export HOME=\"$TMPDIR\" && cd \"$TMPDIR\" && printf '{\"name\":\"demo\",\"version\":\"1.0.0\",\"private\":true}\n' > package.json && export PS1='\\[\\e[36m\\]$\\[\\e[0m\\] ' && clear"
Enter
Sleep 500ms
Show

Type "douse run -- npm install --no-audit --no-fund zod@3.24.2"
Enter
Wait+Screen@30s /fail-mode=closed/
Sleep 1500ms

Type "douse replay --flow-diff enforce | head -n 7"
Enter
Wait+Screen@20s /Audit Hash Chain:/
Sleep 2s

Type "douse audit --verify"
Enter
Wait+Screen@15s /Audit chain valid:/
Sleep 3500ms
