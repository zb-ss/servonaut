# VHS tape for the README demo GIF (docs/screenshots/demo.gif).
#
# Recorded in the hermetic QA sandbox, so everything on screen is synthetic:
# a seeded fleet on fake AWS, OVH and Hetzner services, a local SSH server
# with canned command output, and a scripted AI service
# (docs/demo-ai-script.json). Nothing real is contacted.
#
#   python -m e2e.sandbox up --scenario single --signed-in \
#       --account-email you@example.com --hostname laptop \
#       --ai-script docs/demo-ai-script.json
#   vhs docs/demo.tape            # requires vhs, ttyd, ffmpeg
#   python -m e2e.sandbox down
#
# The recording shows a returning user. Prepare that off camera, after `up`:
#   - give a few servers (app-1, edge-1, web-1, cache-1) a synthetic memory
#     snapshot with e2e/harness/memory_seed.py. Do not probe them: the
#     sandbox's SSH server runs on your machine, so a probe reads it.
#   - allow server memory in the AI chat (Settings -> AI chat).
#   - put a few files in the sandbox home's Downloads folder and in web-1's
#     home on the sandbox's SSH server (<sandbox root>/ssh/remote/web-1/
#     home/deploy, with an app/ folder first), so both Files panes have
#     something to show.
# Without the first two, the first-run memory banner and the memory consent
# dialog interrupt the tour. Record against a released build so the version
# in the title bar matches PyPI.
#
# ttyd/xterm.js cannot send F-keys, hence Ctrl+G for the chat (F2).

Output "docs/screenshots/demo.gif"

Set FontFamily "JetBrainsMono Nerd Font"
Set FontSize 16
Set Width 1440
Set Height 900
Set Padding 10
Set Margin 22
Set MarginFill "#2DD4BF"
Set WindowBar Colorful
Set BorderRadius 10
Set Framerate 25
Set TypingSpeed 55ms

# Start off camera; the first connection records web-1's host key.
Hide
Type "export COLORTERM=truecolor && clear"
Enter
Sleep 500ms
Type "python -m e2e.sandbox run -- ssh web-1 -- true >/dev/null 2>&1; clear; python -m e2e.sandbox run"
Enter
Sleep 10s
Show

# Every server in one list: AWS, OVH, Hetzner and your own
Sleep 3s
Type "p"
Sleep 1.2s
Type "p"
Sleep 1.2s
Type "p"
Sleep 1.2s
Type "p"
Sleep 1.2s
Type "p"
Sleep 1.5s

# Find a server and open its files beside this computer's
Type "/"
Sleep 300ms
Type "web"
Sleep 1.2s
Tab
Sleep 700ms
Type "b"
Sleep 2.5s
# Over to the server pane and into a folder (the cursor starts on "..")
Tab
Sleep 900ms
Down
Sleep 600ms
Enter
Sleep 1.8s

# Console here: run a command in that folder
Type "c"
Sleep 1.5s
Type "docker ps"
Sleep 400ms
Enter
Sleep 3.5s
# Esc leaves the command box, then back to Files, then back to the list.
Escape
Sleep 400ms
Escape
Sleep 900ms
Escape
Sleep 1s

# Ask the AI assistant: it answers with Servonaut's own tools
Ctrl+g
Sleep 1.5s
Type "Which servers are stopped right now?"
Sleep 400ms
Enter
Sleep 6s
Ctrl+g
Sleep 1s

# Every agent call is recorded in Agent activity
Ctrl+p
Sleep 800ms
Type "agent"
Sleep 900ms
Enter
Sleep 5s
