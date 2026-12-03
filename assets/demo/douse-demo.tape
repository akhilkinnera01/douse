# Reproducible Charm VHS tape for Douse README terminal demonstration.
# Run with: vhs assets/demo/douse-demo.tape (requires `douse` and `npm` on PATH)

Output assets/demo.gif

Require douse
Require npm

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 14
Set Width 920
Set Height 490
Set Padding 20
Set TypingSpeed 45ms
Set Framerate 24

Set Theme { "name": "Douse Obsidian", "background": "#111111", "foreground": "#F4F4F5", "cursor": "#5EEAD4", "selectionBackground": "#27272A", "black": "#18181B", "red": "#FF694D", "green": "#5EEAD4", "yellow": "#FBBF24", "blue": "#60A5FA", "magenta": "#C084FC", "cyan": "#5EEAD4", "white": "#F4F4F5", "brightBlack": "#94A3B8", "brightRed": "#FF694D", "brightGreen": "#5EEAD4", "brightWhite": "#FFFFFF" }

Hide
Type "TMPDIR=$(mktemp -d) && DOUSE_DEMO_DATA=\"$TMPDIR/.douse\" && cd \"$TMPDIR\" && printf '{\"name\":\"demo\",\"version\":\"1.0.0\",\"private\":true}\n' > package.json && clear"
Enter
Sleep 500ms
Show

Type "douse run --data-dir \"$DOUSE_DEMO_DATA\" -- npm install --no-audit --no-fund zod@3.24.2"
Enter
Sleep 4s

Type "douse replay --flow-diff enforce"
Enter
Sleep 4s

Type "douse audit --verify --data-dir \"$DOUSE_DEMO_DATA\""
Enter
Sleep 3s
