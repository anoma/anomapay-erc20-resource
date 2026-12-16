# Reproducibly generate proving and verifying keys (ELF and ImageID)

You may generate different ELFs and ImageIDs on different machines and environments. To reproduce the same output and publicly verify that the ELF and ImageID correspond to the circuit source code, use the tool and command below.

## Reproducing the `ANOMAPAY_ERC20_CIRCUIT_ID` committed in `anomapay_erc20_library`

The `ANOMAPAY_ERC20_CIRCUIT_ID` constant in [`anomapay_erc20_library/src/lib.rs`](../anomapay_erc20_library/src/lib.rs) is the `ImageID` of the guest ELF built from this repo at the commit it was last rotated at, which is the tag `v2.0.0`. To reproduce it, check out `v2.0.0` and run:

```bash
cargo risczero build --manifest-path anomapay_erc20_circuit/methods/guest/Cargo.toml
```

which reproduces:

```bash
ELFs ready at:
ImageID: bcab4a348e091a47923a602d09d79077ff8a31f227355c9acdf628b6900db9f3
anomapay_erc20_circuit/methods/guest/target/riscv32im-risc0-zkvm-elf/docker/anomapay-erc20-circuit-guest.bin
```

The same value is also embedded as the committed guest binary at `anomapay_erc20_library/elf/anomapay-erc20-circuit-guest.bin` in this repo.

The committed ELF and `ImageID` are the `2.0.0` build, which used
`anoma-rm-risc0` and `anoma-rm-risc0-gadgets` version `2.0.0` and RISC Zero
`3.1.0`.

The `2.1.0` release bumps `anoma-rm-risc0` / `anoma-rm-risc0-gadgets` to `2.1.0`
and RISC Zero to `3.2.0` (`risc0-zkvm` `3.2.0`, `risc0-build` `3.0.8`). The
resource logic is unchanged, so the `ImageID` was not rotated (see
[below](#imageid-drift-after-future-changes)): building at HEAD gives a
different `ImageID` from the committed one.

For the `2.0.0-rc.5` release, the `anoma-rm-risc0` /
`anoma-rm-risc0-gadgets` bump to `2.0.0-rc.9` moved RISC Zero to `3.1.0`
(`risc0-zkvm` `3.1.0`, `risc0-build` `3.0.7`). The resource logic is unchanged,
but the toolchain and ARM upgrade re-link the guest, so the `ImageID` moves.
RISC Zero `3.1.0` also changes the proof circuits and control root, so receipts
produced by earlier versions must be regenerated, and the deployed verifiers
updated. ARM `2.0.0-rc.9` rotated its own verifying keys too, which the protocol
adapter has to be redeployed against alongside this `ImageID`.

The rotation before that was for the `2.0.0-rc.4` release: the `anoma-rm-risc0` /
`anoma-rm-risc0-gadgets` bump to `2.0.0-rc.8.1` renamed `LogicInstance::root` to
`action_tree_root`, which re-linked the guest without changing its journal.

## ImageID drift after future changes

Running `cargo risczero build` against a later commit may produce an `ImageID` that no longer matches the committed `ANOMAPAY_ERC20_CIRCUIT_ID`. That's expected whenever a transitive dependency changes without the committed ID being rotated — see below.

### Why the values drift

The `ImageID` is a digest over the entire compiled guest binary, which transitively pins:

- the circuit source in this crate (`anomapay_erc20_circuit`),
- `anomapay_erc20_witness` (the resource-logic/constraint code the guest actually links against — this is a guest dependency; `anomapay_erc20_library` is host-only and is **not** compiled into the guest),
- the ARM libraries (`anoma_rm_risc0`, `anoma_rm_risc0_gadgets`),
- the toolchain and any other transitive dependency.

*Any* change to `anomapay_erc20_witness` — including a version bump that does not touch resource-logic behavior — re-links the guest and produces a new `ImageID`. The same is true for ARM library upgrades. The circuit's own source code can be byte-for-byte identical and the `ImageID` will still change.

### Why we do not bump `ANOMAPAY_ERC20_CIRCUIT_ID` on every rebuild

`ANOMAPAY_ERC20_CIRCUIT_ID` is consumed off-chain (app-level checks) and on-chain (the deployed protocol adapter / verifier contracts). Rotating it requires:

1. redeploying the protocol-adapter contracts on every supported chain, and
2. updating the `ID in PA` reference used by downstream integrations.

We only pay that cost when the **circuit logic itself** changes — i.e., when the proof semantics change. Dependency or toolchain bumps that leave the logic unchanged are intentionally allowed to leave `ANOMAPAY_ERC20_CIRCUIT_ID` and the committed `anomapay-erc20-circuit-guest.bin` on the older build, even though `cargo risczero build` would now produce a different `ImageID`.

If you need the two values to agree (e.g., before a release that does change circuit logic), update both together:

1. Rebuild with the command above.
2. Replace `anomapay_erc20_library/elf/anomapay-erc20-circuit-guest.bin` with the freshly built ELF.
3. Update `ANOMAPAY_ERC20_CIRCUIT_ID` in `anomapay_erc20_library/src/lib.rs` to the new `ImageID`.
4. Coordinate the corresponding protocol-adapter redeployment and PA update.


Note: The unstable feature of risc0-zkvm currently causes issues in circuits. This can be temporarily fixed by manually updating the tool. The problem will be fully resolved in the next release of RISC Zero.

```bash
cargo install --force --git https://github.com/risc0/risc0 --tag v3.2.0 -Fexperimental cargo-risczero
```
