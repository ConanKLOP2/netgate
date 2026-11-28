# Decisions (newest last)

## D1 (2026-11-28): WFP over Windows Firewall COM
What: enforce with WFP, own provider + sublayer. Why: clean ownership, non-persistent filters, net events.
Reverse: swap the `wfp` crate for a COM-backed implementation behind the same trait; `core` is unaffected.
Status: approved by the user on 2026-11-28.

## D2 (2026-11-28): Toolchain pinned by `rust-toolchain.toml` (stable + rustfmt + clippy)
Why: this machine has no rustup default, and CI uses the same file.
