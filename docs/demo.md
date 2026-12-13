# DEMO

baohsm on a Dabao (`RAH94S`, OEM mode, v0.2.0): flashing, the token, OpenSSL,
step-ca and OpenBao. Captions marked `chip:` name the hardware each step uses.

![baohsm on a Dabao](demo.gif)

Watch it in a player you can pause and copy from on
[asciinema.org](https://asciinema.org/a/690PHGeyjfos4Zy1), or play
[demo.cast](demo.cast) with `asciinema play`.

## RECORDING IT

```sh
BAOHSM_DEVICE=/dev/cu.usbmodemXXXX3 scripts/record-demo.sh   # press RESET when asked
scripts/record-demo.sh --render-only                         # render again, no board
```

The token's user PIN must be 123456, and it is shown: use a board that holds
nothing. `DEMO_FLASH=0` skips flashing. Record from a clean checkout.
