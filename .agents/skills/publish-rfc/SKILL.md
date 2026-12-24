---
name: publish-rfc
description: Write, accept or retire an opentide RFC. Only for a change that extends the framework (a new platform, language, object revision or subsystem, or a new rule every platform follows). A correction to an existing spec has no RFC; use change-spec, which decides.
---

# Publish an RFC

**Come here from [change-spec](../change-spec/SKILL.md), step 1.** If you have not answered its three questions, do that first. If all are no, there is no RFC to write.

## Write a draft

1. Read the issue, or open one in opentidehq/specifications. Search `rfcs/` for proposals it touches.
2. Copy [0000-template.md](../../../rfcs/0000-template.md) to `rfcs/NNNN-short-title.md`. `NNNN` is the next number after the highest in the [index](../../../rfcs/README.md) and in open pull requests. A number is never reused.
3. Fill in the header. The **Extends** line gives the question that was answered yes, and what is new:

   | Yes to | Line |
   |---|---|
   | Question 1 | ``- **Extends:** question 1, adds `specs/simulation.md` `` |
   | Question 2 | ``- **Extends:** question 2, opens `threat::2.0` `` |
   | Question 3 | ``- **Extends:** question 3, sets a rule for every platform in `specs/deployment-state.md` `` |

   `scripts/test_rfc_status.py` checks it: a spec that already exists is not new, and a rule for every platform is not in one platform's spec.
4. Write the sections. Show the design, with examples. An RFC that adds a platform or a new major revision of its block also follows [platform-rfc](../platform-rfc/SKILL.md).
5. Add its row to the index, status `draft`. Name the specs it will change. Leave the normative ones as they are; a new spec can come with it, with `status: draft`.

## Accept it

Only when the person says so. In one pull request:

- [ ] `Status: accepted`, an `Accepted:` line with the date, and the row in the index
- [ ] Every spec it names is updated as in [change-spec](../change-spec/SKILL.md), step 2. A new one is `normative`, and its first History row links the RFC
- [ ] No text still calls it a draft (`grep -rn NNNN rfcs specs`)

If the person asked for the extension itself and not for a proposal, the RFC and its specs can land accepted in the same pull request.

After that the spec leads. A correction changes the spec and not the RFC, and never gets an RFC of its own.

## Retire it

Set `Status: superseded`, add a `Superseded:` line that links what replaces it, and keep the file, so that links to it work. [RFC 0042](../../../rfcs/0042-harfanglab-sources-and-yara-ids.md) is an example.
