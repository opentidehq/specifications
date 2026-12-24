# Migration to `objective::2.0`

Written by hand from [objective-2.0, Migration](../../../specs/objects/objective-2.0.md#migration).

- `before/` and `after/`: an `objective::1.x` file and the `objective::2.0` file its migration writes, under the same name. Compare them as parsed documents: keeping the comments and the layout, as `after/` does, is a SHOULD.
- `needs-person/`: files a migration MUST NOT rewrite.
- `expected.json`: the path that stops each file of `needs-person/`.

`scripts/test_objective_2_0.py` checks a reference migration against these files, and migrates every valid `objective::1.x` fixture of this repo with it.
