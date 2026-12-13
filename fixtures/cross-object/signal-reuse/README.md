# Signal reuse workspaces (RFC 0011)

Two workspaces of `objective::1.0`, `objective::1.1` and `rule::1.0` documents, and `expected.json`, written by hand from [RFC 0011](../../../rfcs/0011-signal-reuse.md) and [objective-1.1](../../../specs/objects/objective-1.1.md).

- `valid/`: no diagnostics. `expected.json` lists each objective's effective signals, each rule's direct and indirect coverage, the rules that implement each signal, and every object's MISP `opentide-relation` values.
- `invalid/`: every cross-file code of [validation.md](../../../specs/validation.md#signal-bindings), at its path. The single-file codes are in `fixtures/invalid/`.

Index order is the paths below each workspace directory, in byte order. `scripts/test_rfc_0011.py` checks a reference reading of the rules against `expected.json`; an implementation vendors this directory and checks its own.
