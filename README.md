# baohsm

An open hardware security module for the Baochip-1x (Dabao board), with a
PKCS#11 host module.

Status: planning. Nothing here is implemented or audited yet.

## Goal

Hold private CA keys and a secrets-manager unseal key on cheap, inspectable
hardware, behind the interface existing software already speaks, with a path to
post-quantum signatures as that software gains support.

## Shape

- `device/`: a Xous application for the Dabao. It keeps keys in the chip's
  keystore and answers a small framed protocol over USB.
- `host/`: a Rust PKCS#11 module that translates Cryptoki calls into that
  protocol. An ssh-agent may follow, on the same protocol.

## Milestones

1. Device protocol, PKCS#11 skeleton and an emulator build, tested with
   `pkcs11-tool`.
2. AES-256-GCM wrap and unwrap, proven against an OpenBao PKCS#11 seal.
3. Classical signing (P-384, P-521), proven against step-ca.
4. ML-DSA through the PKCS#11 3.2 mechanisms.
5. Wrapped key backup, PIN retry limiting on a one-way counter, and the
   lockdown and countersigning boot path.

## Threat model, briefly

The device is meant to stop a compromised host from copying keys. It does not
claim resistance to an attacker with physical access and lab equipment: the
Baochip-1x is uncertified and its side-channel hardening is unproven.
