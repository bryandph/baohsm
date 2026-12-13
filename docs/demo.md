# DEMO

baohsm v0.2.0 on a Dabao (`RAH94S`, in OEM mode): flashing, the token, OpenSSL,
step-ca and OpenBao. Captions marked `chip:` name the hardware each step uses.

![baohsm on a Dabao](demo.gif)

The recording is also on [asciinema.org](https://asciinema.org/a/690PHGeyjfos4Zy1),
in a player that can pause and copy text.

## RECORDING IT

```sh
BAOHSM_DEVICE=/dev/cu.usbmodemXXXX3 scripts/record-demo.sh [OUTDIR]  # press RESET when asked
scripts/record-demo.sh --render-only [OUTDIR]                        # render again, no board
```

`scripts/record-demo.sh` records `nix run .#demo` (`scripts/demo.sh`) with
asciinema and writes `demo.cast`, `demo.gif` and `demo.mp4`, a 4K video, to OUTDIR,
`target/demo` by default, and the small `docs/demo.gif` this page shows. The cast
holds the demo's throwaway OpenBao root token in clear, so it stays out of the
repository. `--render-only` renders an existing `demo.cast` again.

The demo runs on macOS: it copies images to `/Volumes/BAOCHIP` and loads the module
as a `.dylib`. It waits for Enter before each command; `DEMO_PAUSE=N` runs it
unattended, N seconds per pause, and is needed without a terminal. `DEMO_FLASH=0`
skips flashing, for a board already running the OEM test images. The token's user
PIN must be 123456, and it is shown: use a board that holds nothing. Every key the
demo makes is destroyed when it ends. Record from a clean checkout, so the commands
show no uncommitted-change warnings.
