#!/usr/bin/env bash
# Records scripts/demo.sh against a board and renders it as a 1080p video.
#
#   BAOHSM_DEVICE=/dev/cu.usbmodemXXXX3 scripts/record-demo.sh [OUTDIR]
#
# Writes OUTDIR/demo.cast (for asciinema.org), demo.gif and demo.mp4; OUTDIR
# defaults to target/demo. Without DEMO_PAUSE the demo waits for Enter before
# each command; with it, it runs unattended with that many seconds per pause.
# The board's user PIN must be the demo PIN 123456.
set -euo pipefail

: "${BAOHSM_DEVICE:?set BAOHSM_DEVICE to the board, e.g. /dev/cu.usbmodemXXXX3}"
out=${1:-target/demo}
mkdir -p "$out"
# Without a terminal (CI, or an agent), record headless; DEMO_PAUSE must be set.
headless=()
[[ -t 0 ]] || headless=(--headless)

demo=$(nix build .#demo --no-link --print-out-paths)/bin/baohsm-demo
nix shell nixpkgs#asciinema -c \
  asciinema rec "${headless[@]}" --overwrite --return --idle-time-limit 2 --window-size 140x36 \
  --title "baohsm on a Dabao" --command "$demo" "$out/demo.cast"

nix run nixpkgs#asciinema-agg -- --quiet --font-size 20 --theme monokai \
  --last-frame-duration 5 "$out/demo.cast" "$out/demo.gif"

# The GIF's frames at 30 fps, centred on a 1920x1080 frame in the theme's
# background colour, in H.264 that YouTube and every editor accept.
nix run nixpkgs#ffmpeg -- -y -loglevel error -i "$out/demo.gif" \
  -vf "fps=30,scale=w=1920:h=1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2:color=0x272822" \
  -c:v libx264 -crf 18 -pix_fmt yuv420p -movflags +faststart "$out/demo.mp4"

ls -lh "$out"
