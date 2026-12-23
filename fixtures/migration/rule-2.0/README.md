# Migration to `rule::2.0` (RFC 0012)

Written by hand from [rule-2.0, Migration](../../../specs/objects/rule-2.0.md#migration).

- `before/` and `after/`: a `rule::1.x` file and the `rule::2.0` file its migration writes, under the same name. Compare them as parsed documents: keeping the comments and the layout, as `after/` does, is a SHOULD.
- `needs-person/`: files a migration MUST NOT rewrite.
- `expected.json`: the 1.x paths reported for each file of `before/`, and the path that stops each file of `needs-person/`.

`scripts/test_rfc_0012.py` checks a reference migration against these files, and migrates every valid `rule::1.x` fixture of this repo with it: each result validates as `rule::2.0`, with the payload of its platform blocks unchanged.
