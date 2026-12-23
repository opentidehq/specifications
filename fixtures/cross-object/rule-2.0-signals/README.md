# Workspaces of `rule::2.0` signals (RFC 0012)

Two workspaces and `expected.json`, written by hand from [rule-2.0](../../../specs/objects/rule-2.0.md).

- `valid/`: rules that list several entries, an objective, a signal and nothing. `expected.json` gives each rule's direct coverage (`signals` is `null` when the objective is covered fully, and otherwise names the signals that cover it in part), its indirect coverage, its resolved techniques with no platform block, and its open blind spots.
- `invalid/`: every code that needs more than one file, at its path. `signal_covered_by_objective` is info and `search_platform_not_enabled` a warning. The codes of one file are in `fixtures/invalid/`.

`enabled_platforms` in `expected.json` is an input: the platforms both workspaces enable. `scripts/test_rfc_0012.py` checks a reference reading of the spec against `expected.json`. An implementation vendors this directory and checks its own.
