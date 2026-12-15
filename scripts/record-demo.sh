#!/usr/bin/env bash
# Records scripts/demo.sh against a board and renders it as a 4K video.
#
#   BAOHSM_DEVICE=/dev/cu.usbmodemXXXX3 scripts/record-demo.sh [OUTDIR]
#   scripts/record-demo.sh --render-only [OUTDIR]
#
# Writes OUTDIR/demo.cast (for asciinema.org), demo.gif and demo.mp4, the 4K
# video; OUTDIR defaults to target/demo. It also writes docs/demo.gif, the
# small copy that docs/demo.md shows. Without DEMO_PAUSE the
# demo waits for Enter before each command; with it, it runs unattended with
# that many seconds per pause. The board's user PIN must be the demo PIN
# 123456. --render-only skips the recording and renders OUTDIR/demo.cast again.
set -euo pipefail

render_only=0
if [[ ${1:-} == --render-only ]]; then
  render_only=1
  shift
fi
out=${1:-target/demo}
mkdir -p "$out"

if [[ $render_only == 0 ]]; then
  : "${BAOHSM_DEVICE:?set BAOHSM_DEVICE to the board, e.g. /dev/cu.usbmodemXXXX3}"
  # Without a terminal (CI, or an agent), record headless; DEMO_PAUSE must be set.
  headless=()
  [[ -t 0 ]] || headless=(--headless)
  demo=$(nix build .#demo --no-link --print-out-paths)/bin/baohsm-demo
  nix shell --inputs-from . nixpkgs#asciinema -c \
    asciinema rec "${headless[@]}" --overwrite --return --idle-time-limit 2 --window-size 140x36 \
    --title "baohsm on a Dabao" --command "$demo" "$out/demo.cast"
fi

# 140 columns by 36 rows at 40 px is about 3400 by 2000 pixels: the text is
# drawn at 4K, not scaled up to it.
nix run --inputs-from . nixpkgs#asciinema-agg -- --quiet --font-size 40 --theme monokai \
  --last-frame-duration 5 "$out/demo.cast" "$out/demo.gif"

# The GIF's frames at 30 fps, centred on a 3840x2160 frame in the theme's
# background colour, in H.264 that YouTube and every editor accept.
nix run --inputs-from . nixpkgs#ffmpeg -- -y -loglevel error -i "$out/demo.gif" \
  -vf "fps=30,pad=3840:2160:(ow-iw)/2:(oh-ih)/2:color=0x272822" \
  -c:v libx264 -preset slow -crf 18 -pix_fmt yuv420p -movflags +faststart "$out/demo.mp4"

# The copy in docs/: a GIF small enough for GitHub to show inline. The cast
# stays out of the repo; it holds the throwaway OpenBao root token in clear.
nix run --inputs-from . nixpkgs#asciinema-agg -- --quiet --font-size 16 --fps-cap 10 --theme monokai \
  --last-frame-duration 5 "$out/demo.cast" docs/demo.gif

ls -lh "$out" docs/demo.gif
