---
name: change-spec
description: Change or review anything normative in opentidehq/specifications (specs, vocabularies, fixtures, lints). Start here for every change, also when the request says "write an RFC". It decides first between a spec update and an RFC, then gives the steps and the review.
---

# Change a spec

## 1. Decide: spec update or RFC

Answer the [three questions](../../../GOVERNANCE.md#when-a-change-needs-an-rfc) from the change itself, before you write a file:

1. Does it add something opentide does not have?
2. Does it open a new object revision, or a new major revision of a block or a workspace file?
3. Does it set or replace a rule that every platform, object or vocabulary follows?

**All no, or unsure: a spec update.** Go to step 2. If the request said "RFC", make the update and tell the person which question you answered no to.

**One yes: an RFC.** Follow [publish-rfc](../publish-rfc/SKILL.md). Its header has to name what is new.

A request can hold both. Split it: the correction ships now, and the extension is proposed on its own.

## 2. Make the update

1. Find the spec in [SPECS.md](../../../SPECS.md), and search `specs/` for other places that state the same fact. If it already says what was asked, change nothing: the work is in opentide.
2. Change the text. State the requirement with MUST, SHOULD or MAY, and the reason in a sentence. Mark what nobody confirmed **Unverified**.
3. Add or change the fixtures that show it, a failing one included when something is now refused, and extend the test in `scripts/` that reads them.
4. For each spec whose requirements changed: raise `version` by one minor step, add a History row, and update its row in `SPECS.md`. Several findings in one pull request share one version. A typo, a link or a clearer sentence with the same meaning needs no new version.
5. Add one [CHANGELOG.md](../../../CHANGELOG.md) section at the top, `## <spec> <version>`, with every spec of the change in the heading. A breaking change starts with **Breaking** and says what a user has to do.
6. After a change to `vocabularies/` or `schemas/pins/`, run `python3 scripts/vocabulary_index.py`.
7. Run the [checks](../../../AGENTS.md#checks).

## 3. Look ahead to opentide

opentide's CI compares itself with this repository, so two kinds of change turn it red as soon as they merge. Prepare its pull request first:

| Change here | In opentide |
|---|---|
| `vocabularies/` or `schemas/pins/` | `cargo xtask vocab sync`, against the new state |
| A field row of a platform or an object | `cargo xtask spec-fields`: the row and the model's description must agree |

## 4. Review

- [ ] There is no new file in `rfcs/`, or its **Extends** line holds up against the three questions.
- [ ] No other spec, fixture or page still says the old thing.
- [ ] Each changed requirement has a fixture that would fail without it, or a reason why none can.
- [ ] What a vendor does is backed by its documentation or a tenant, or marked **Unverified**.
- [ ] Someone who only reads the changelog knows whether they have to act.
- [ ] The pull request says what kind of change it is and why, in one line.
