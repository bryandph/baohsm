# DEMO

A terminal session against a Dabao board, recorded on 2026-12-12 on `RAH94S` in OEM
mode, running the 0.2.0 image built from the `v0.2.0` tag. The board holds nothing,
so the session uses the demo PIN 123456 and shows it.

![baohsm on a Dabao: the token, OpenSSL, step-ca and OpenBao](demo.gif)

[demo.cast](demo.cast) is the same session for `asciinema play`, where it can be
paused and its commands copied.

## WHAT IT SHOWS

It opens with the hardware: the board, the chip and its revision, and the parts of
the chip baohsm uses. Through the session a caption marked `chip:` names the part
that does the work in the next step: the public-key (PKE) engine, the AES engine, the
TRNG, the one-way counters or the collateral keys, or the CPU where a step runs in
software.

- Flashing: the images for a board in OEM mode are built, RESET is pressed, the
  loader and then the kernel and application are copied to the `BAOCHIP` drive, and
  the bootloader's console is told to boot them.
- The board: its serial port, and `baohsm collateral`, which reports OEM mode and
  keyed collateral.
- The token through the PKCS#11 module: `pkcs11-tool` lists it, reads 32 bytes from
  the chip's TRNG, and is refused with a wrong PIN.
- OpenSSL: a P-384 key and an ML-DSA-65 key are made on the board, and `openssl req`
  signs a certificate with each through pkcs11-provider; `openssl verify` accepts
  both.
- step-ca: a P-384 root key and an RSA-3072 intermediate key are made on the board,
  with their certificates. step-ca runs on the intermediate's key and issues a
  certificate, which `step certificate verify` checks against the root.
- OpenBao: an AES-256 key on the board seals it. It initialises with no unseal keys
  to type, stores a secret, and after a restart comes back unsealed with the secret.
- Timing: the rows of the table in [security.md](security.md) for the PIN check and
  for the nonce multiplication, before and after signing split the nonce.

Every key the session makes is destroyed when it ends.

## RECORDING IT

`nix run .#demo` runs the session against a board, with every tool it uses. It needs
`BAOHSM_DEVICE` set to the board's serial port and a token whose user PIN is
123456; use only a board that holds nothing. Each command is typed out and run when
Enter is pressed, or after `DEMO_PAUSE` seconds when that is set. It starts by
flashing the board and waits for RESET to be pressed; `DEMO_FLASH=0` skips that, for
a board already running the images.

`scripts/record-demo.sh` records the session with asciinema and renders it:
`target/demo/demo.cast`, `demo.gif` and a 3840x2160 `demo.mp4`, and the smaller
copies here, `demo.cast` and `demo.gif`. With `--render-only` it renders an existing
recording again without the board.

```sh
BAOHSM_DEVICE=/dev/cu.usbmodemXXXX3 scripts/record-demo.sh
scripts/record-demo.sh --render-only
```

Run it from a clean checkout: the session shows the checkout's path, and Nix prints
a warning into it when the tree has uncommitted changes.

## SEE ALSO

[development.md](development.md), [security.md](security.md),
[benchmark.md](benchmark.md)
