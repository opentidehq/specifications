# RFC 0052: Threat simulation

- **RFC:** 0052
- **Title:** Threat simulation: run a threat's procedures on test machines over SSH, and check which rules would have caught them
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-23
- **Spec:** on acceptance: `specs/simulation.md` (new), and the files of [section 11](#11-affected-files-on-acceptance)
- **Issue:** [specifications#334](https://github.com/opentidehq/specifications/issues/334)
- **Depends on:** RFC 0049 (`threat::2.0`, procedures) and RFC 0050 (`objective::2.0`, approaches and the entity map), both being written, and [RFC 0025](0025-exclusions-on-every-platform.md) (exclusions). This RFC cannot be accepted before the first two.
- **Related:** RFC 0046 (rule unit tests), RFC 0047 (visibility check) and RFC 0051 (visibility), all drafts, [RFC 0023](0023-backtesting-and-alert-budgets.md) (schedules and what counts as an alert), [RFC 0024](0024-drift-detection.md) (drift)

## Summary

A procedure of a threat MAY carry the commands that reproduce it. `opentide simulate` connects to a test
machine over SSH, runs those commands, cleans up, and waits until the logs have arrived. It then runs the
query of every rule that claims to detect the procedure, and says which rules would have raised an alert.

It works from CI, on the default branch, on a schedule that the user sets there. A policy says how old a
result may be and how long a night may take. opentide picks what is due and attacks different machines at
the same time. A pull request never starts a simulation. No alert is raised: opentide generates a standing
exclusion for the test machines.

Four decisions are proved in Verus: when a command may be sent, what the generated exclusions cover, when a
result may say "Caught" or "Missed", and what a night leaves out ([section 10](#10-what-must-be-proved)).

Nothing here is built, and no command was run on any machine.

## Motivation

Coverage in opentide is a claim. An approach says that it detects a procedure, and a rule says that it
implements the approach. Nothing shows that the claim is true.

- A [backtest](../specs/backtest.md) counts alerts on past data. Zero alerts is what a broken rule shows,
  and also what a good rule shows in a quiet month.
- A unit test (RFC 0046) replays sample logs. It cannot see that the logging was switched off.
- The visibility check (RFC 0047) says that a log still arrives. It says so for the kinds of records that
  come often enough to judge, and the ones that matter for detection are mostly rare.

A simulation tests the whole path: the attack, the logging on the machine, the way into the platform, and
the query.

## Detailed design

### 1. Commands on a procedure

These fields belong to `threat::2.0`. No release registers it yet, so they are part of its first form.

```yaml
procedures:
  - name: Create a task with schtasks.exe
    uuid: 2b560980-d4c6-428c-963f-697e7e29938c
    steps:
      - action: Runs schtasks.exe with /create
        command: schtasks /create /sc daily /tn "{{run}}" /tr calc.exe /st 09:00
        traces:
          - log: Windows Security::4688
            detail: schtasks.exe with /create
      - action: The Task Scheduler service registers the task
        traces:
          - log: Windows Security::4698
    cleanup: schtasks /delete /tn "{{run}}" /f
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `steps[].command` | string, or map[surface, string] | no | What reproduces the step, in a harmless form. Left out when the step happens by itself or cannot be reproduced. What the attacker really ran belongs in `action`. |
| `steps[].on` | string | no | The label of another machine that the step runs on. |
| `cleanup` | string, map[surface, string], `reset` or `none` | to run | Undoes the procedure. `reset` restores the whole machine. `none` says that nothing is left behind. |
| `setup` | string or map[surface, string] | no | What must exist before the attack. It is not part of the attack. |
| `shell` | `powershell`, `cmd`, `bash`, `zsh`, `sh` or `none` | no | The language of all commands of the procedure. Default: PowerShell on Windows, Bash on Linux, Zsh on macOS. `none` sends each line as it is, for a network device. |

- A procedure without `cleanup` MUST NOT run. Its commands are documentation.
- An export MUST keep `command` as text, and MUST leave out `setup`, `cleanup` and `on`. A threat that is
  imported therefore cannot run until somebody writes a cleanup for it.
- In a threat of kind `technique` or `tool`, each procedure runs and cleans up by itself. In a `malware` or
  `campaign`, all procedures are one **unit**: they run in file order on one machine and clean up in
  reverse order at the end, so that a rule which correlates them has something to join.

Two placeholders are replaced before a command is sent:

| Placeholder | Value |
|-------------|-------|
| `{{run}}` | The run's id for this procedure, `opentide-` and 8 lower-case hexadecimal digits. New for every run. |
| `{{target.host}}` | The `host` of the machine with the label `target`. |

Their values MUST hold only letters, digits, `.`, `:` and `-`, so that they cannot change the structure of a
command in any shell above. Any other `{{…}}` is an error.

### 2. The machines file

`.opentide/configurations/simulation.toml`, contract `simulation.config::1.0`:

```toml
[simulation]
owner = "detection-lab"
timeout = "2m"
wait = "30m"

[policy]
every = "7d"
budget = "3h"

[[overrides]]
name = "worst-first"
conditions = { severity = ["Highly significant incident"] }
every = "1d"

[[overrides]]
name = "needs-a-reset"
conditions = { cleanup = "reset" }
every = "30d"

[[machines]]
name = "win-lab-01"
host = "10.20.0.15"
user = "simulator"
key = "$SIMULATION_SSH_KEY"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyExampleOnlyExampleOnlyExample"
labels = ["OS::Windows::Desktop::11", "domain-member"]
asset = "Workstations"
seen_as = ["WIN-LAB-01", "win-lab-01.lab.example", "10.20.0.15"]
tenants = ["sentinel/lab"]
reset = "./lab/restore-snapshot.sh win-lab-01"
```

| Key of a machine | Required | Description |
|------------------|----------|-------------|
| `name` | yes | Unique. Its slug, `[a-z0-9-]`, is unique too. |
| `host`, `user`, `key` | yes | How to connect. `key` is a secret reference, never a key. A certificate is allowed. |
| `host_key` | yes | The machine's public key, or that of the authority that signs its keys. |
| `connect` | no | A command that carries the connection ([section 3](#3-the-connection)). |
| `labels` | yes | What the machine is: values of `surface`, which procedures are matched with, and labels of your own. |
| `asset` | no | The asset of the visibility files that this machine stands in for. |
| `seen_as` | yes | Every name, address and account that logs use for this machine. |
| `tenants` | yes | `<platform>/<tenant>`: where its logs go. Rules are checked there and nowhere else. |
| `reset` | no | A command on the runner that restores the machine. |

| Key of `[simulation]` | Default | Description |
|-----------------------|---------|-------------|
| `owner` | required | The owner written into the generated exclusions |
| `timeout` | `2m` | The longest time for one command |
| `wait` | `30m` | The longest wait for logs, once a run |

`opentide simulate identify` fills `seen_as`. It signs in to each machine, asks for its names and
addresses, leaves a [marker](#5-when-the-query-runs), finds the marker in each dataset and reads what that
log calls the machine. A log may use another name than the machine does: in seven recorded attack runs on
Linux ([CAM-LDS](https://zenodo.org/records/18861762)), all 936 network alerts about an attacked machine
named the firewall as the host, and the machine only as an address.

### 3. The connection

- opentide MUST use the OpenSSH client of the machine it runs on. It has no SSH library.
- The host key MUST match `host_key`. It MUST NOT be accepted on first sight.
- Agent, port and environment forwarding MUST be off. A CI secret MUST NOT reach a test machine.
- `connect` is run as SSH's `ProxyCommand`. It covers AWS Session Manager and EC2 Instance Connect
  Endpoint, Google Cloud IAP, Azure Bastion, Azure Arc, Cloudflare, Teleport and a jump host, because each
  documents such a command. One that opens a local port instead, as Azure Bastion does, contains `{port}`.
- No gateway is needed. A runner inside the lab, or one that joins its private network, needs no `connect`.
- `connect` and `reset` are the only commands of a simulation that run on the runner. They come from the
  same trusted checkout as everything else.
- The shell is started with the command as its input. PowerShell's encoded commands MUST NOT be used,
  because many rules look for them.

### 4. The night

CI starts the run on the schedule that the user sets there. The policy decides what that run tests. opentide
works out how, and that part is not configurable.

#### What is tested

A procedure is **eligible** when an enabled rule claims it, it has a `cleanup`, and a machine fits it. It is
**due** when its last result is as old as its `every`, or when it changed: its commands, or the compiled
query of a rule that claims it.

There is one hard limit, and it is time. `budget` is the longest that a run may take, from its start to its
report. There is no limit on the number of procedures, because a number says nothing about how long a night is.

- opentide first sets aside `wait`, and the time that queries took in the last run. What is left is for
  attacks.
- Due procedures are ranked by how overdue they are: the age of the last result divided by `every`. One that
  should run daily and is 2 days old (2.0) goes before one that should run weekly and is 8 days old (1.1). One
  that changed counts as at least 2.0. One that was never tested starts at 2.0 and rises from there.
- opentide plans in that order. Each unit takes the earliest free time on any machine that fits. A unit that
  must wait for its place does not hold up the ones behind it.
- What finds no place MUST be named in the report with the reason, and stays due. Being overdue raises its
  rank every night, so a unit that fits the budget by itself does not wait for ever.
- The length of a unit is its last measured time. For a first run it is the sum of its timeouts, at most a
  tenth of the attack time.

`every = "1d"` therefore means everything every night, as far as the budget goes. `every = "7d"`, the default,
means that each result is at most a week old. When that cannot be kept, the report lists what is overdue.

#### What runs at the same time

- **Different machines attack at the same time.** One CI job holds all the connections. It mostly waits, so
  one runner is enough.
- **One machine runs one unit at a time.** Two attacks at once could not be told apart, and one cleanup could
  undo the other attack.
- **Machines that fit the same procedures are a pool.** Whichever is free first takes the next unit. A second
  machine of a kind shortens the night, with no change to the policy.
- **A unit that needs two machines**, because of a step with `on` or `{{target.host}}`, holds both.
- **Units that one rule claims stay apart**, so that the rule cannot join two attacks into one alert. For a
  rule that judges each event alone, one minute is enough. For a rule that groups or correlates events, it is
  the rule's lookback. That applies to one machine, or to all of them when the rule does not group by a host
  or address. opentide reads this from the rule's lowered query (RFC 0045), and assumes grouping by something
  else where a language does not lower yet.
- **All attacks first, then one wait, then all queries.** Each rule is queried once for all of its windows,
  within the limits that `opentide backtest` already keeps for each platform.

The plan is made before the first attack. When the night goes differently, a unit starts only while the same
conditions still hold for the times as they were. A machine that fails drops out, and its units go to another
one that fits, or stay due. [Section 6](#6-which-matches-count) judges by the real times, never by the plan.

#### Where it runs, and what each test leaves

| Where | What happens there |
|-------|--------------------|
| The CI job | Picks and plans, holds the SSH connections, waits, sends the queries, writes the report and the record |
| The test machine | Runs the commands of one unit at a time. It holds no key, no query and no opentide software |
| The platform | Receives the logs as always and answers read-only queries |

Every unit gets a **folder of its own** on each machine it uses, `opentide/<run id>/` in the home of the SSH
user. It is not in the system's temporary folder, because many rules look at programs that start from there.

- Each command starts in that folder, so a relative path in a command stays inside it.
- Before the first command, opentide writes the unit's cleanup into the folder. When the job is killed in the
  middle, the next run finds the folder and cleans up before it does anything else.
- After a successful cleanup or reset the folder is deleted. A folder that remains is a debt of the machine
  ([section 10.1](#101-the-gate-gaters)).
- `opentide/lock/` is created in one step at the start and names the run. While it exists no other run uses the
  machine, whether from CI or from a person's computer. One that is older than the budget of its run is taken
  over, and the machine is treated as owing a cleanup.
- A machine with `shell: none` has no folder. Its debts are kept in the record only.

**A folder isolates files, and nothing else.** Services, registry keys, accounts and processes are the
machine's. That is why `cleanup` is required, and why `reset` exists. opentide does not start a container or a
virtual machine for each test: endpoint agents and audit logs belong to a real, enrolled machine. A team that
wants a fresh machine sets `reset`.

#### Before the first attack

opentide MUST check each machine: it answers, the host key matches, the lock is free, no debt is left, its
clock is read, and its range exclusion is deployed. It then makes the quiet run
([section 6](#6-which-matches-count)), which does everything a unit does except attack, the folder included.

When the visibility check (RFC 0047) reports every dataset that a procedure needs as `silent`, the procedure is
not run, its result is "No logs", and it stays due. On `cannot_say` it runs, because an attack is a good way
to find out.

#### What the policy exposes

| Key | Default | Question it answers |
|-----|---------|---------------------|
| `every` | `7d` | How old may a result be? |
| `budget` | `3h` | How long may a run take? The hard limit |
| `parallel` | every machine | How many machines may be attacked at once, for a lab whose link, licence or platform quota needs it |
| `reset` | `when-needed` | `nightly` also resets every machine that has a `reset` before the first attack |
| `[[overrides]]` | none | Which procedures need another `every`, or `"never"`? |

An override is chosen by `severity`, `threats`, `procedures`, `surface` or `cleanup`, and resolves as in
[backtest.toml](../specs/backtest.md#which-budget-applies): the last match wins. A procedure set to `never` is
listed in the report as switched off.

Everything else is built in, because a wrong choice would make results wrong and not only slower: the ranking,
one unit at a time, the distance between units, the folder, the lock, the quiet run, the cleanup and the single
wait.

#### An example: 100 threats, 400 procedures

We ran this way of planning on made-up workspaces of 100 threats with four procedures each, all of them claimed
by a rule. With the default `budget`, about 2 hours are left for attacks.

| Windows, Linux, cloud machines | Tested in the first night | All 400 tested after |
|--------------------------------|--------------------------:|---------------------:|
| 1, 1, 1 | 154 | 7 nights |
| 2, 1, 1 | 209 | 5 nights |
| 4, 2, 1 | 350 | 4 nights |
| 8, 4, 2 | 381 | 4 nights |

So three machines keep the default promise of a week, just. One procedure at a time, each with its own wait of
30 minutes, would take more than 200 hours. More machines help until the last few procedures are left. Those
are claimed by one rule that groups over a day or more, and have to run on different nights.

These numbers show how the plan behaves, not how long a real night takes. How long commands take, which share
of rules group (a quarter here) and how far they look back are guesses. With half of the rules grouping, the
first night tests 142 to 354. `opentide simulate --plan` answers this for a real workspace, without
contacting a machine.

#### The limits of CI

| CI | A job's time limit | What `opentide setup ci --simulate` does |
|----|--------------------|------------------------------------------|
| GitHub | 6 hours on GitHub's runners | Sets the job's limit to `budget` plus 30 minutes, and refuses more than 6 hours for GitHub's runners |
| GitLab | 60 minutes unless set otherwise. A job that prints nothing for an hour is dropped | Sets the job's limit, and prints progress |
| Azure Pipelines | 60 minutes on Microsoft's agents for a private project, unless capacity is paid for | Sets the job's limit, and warns |

The extra 30 minutes are for cleaning up. When the time is up, no unit starts, running units are cleaned up,
and attacks that were not judged yet have no result and stay due.

#### The record

`.opentide/states/simulations/<threat uuid>.json` holds, per procedure, the date and length of the last run,
the digest of its commands and of the compiled queries, and the result per rule and tenant. It holds no
output, address or machine name. The nightly job writes it through the
[production write-back](../specs/workspace.md#production-deployment-state), as the applied-exclusions record
is. Without it opentide could not know what is due.

### 5. When the query runs

A fixed delay is too short or a waste. opentide leaves a **marker**, a harmless command with an id of its
own, before the first attack and after the last one.

- When the last marker is in a dataset, the attacks before it are taken to be there as well. opentide MUST
  then wait as long again as the marker took. In 1,576 recorded cases an earlier event of the same source
  arrived later ten times, by a hundredth of a second. That was one small lab.
- A dataset that no marker fits uses `delay` of the visibility files, else the usual delay that
  `opentide sync` measured (RFC 0047).
- opentide MUST NOT wait longer than `wait`. A dataset whose marker did not arrive by then has the state
  *unknown*, never *arrived*.

The query then runs over **every window that the rule's own schedule would have read** during the attack, as
[Schedules and runs](../specs/backtest.md#schedules-and-runs) defines them, with the rule's threshold and
grouping. A result that depends on the schedule's start says so: "caught at 18 of 20 start minutes".

**Too late.** At the end of the night all logs are there. The live rule looked earlier. Where the platform
keeps the time of arrival, the same query MUST also run over only the logs that had arrived when that
window's run would have looked. For a rule that looks back exactly one interval, an event that arrives 20
minutes late is missed 25% of the time when the rule runs hourly on Sentinel, by our calculation. 1,897 of
2,558 public Sentinel rules look back exactly one interval.

Where there is no time of arrival, the report MUST say that this was not checked.

### 6. Which matches count

A query reads all of a tenant's data. A match counts only when both hold:

1. **It belongs to the attack's minutes**: from the start of the first step to the start of the cleanup.
   What `setup` or `cleanup` caused does not count.
2. **It is tied to the run**, in one of two ways:
   - **By the run's id.** The match holds the value of `{{run}}`.
   - **By the machine.** A host, address or account of the match is in `seen_as`, compared without case, in
     any role. The rule's entity map (RFC 0050) says which columns those are. This tie counts only when the
     rule did **not** match the machine in the quiet run, and when no other attack that the rule claims, of
     this night or an earlier one, lies in the window.

The **quiet run** happens once in a night, before the first attack: opentide signs in to each machine and
does everything a unit does, except attack. In one
recorded attack, three rules matched the attacked machine, and all three had matched it in the quarter of an
hour before as well.

### 7. Results

One result for each procedure, rule and tenant:

| Result | JSON | Meaning |
|--------|------|---------|
| Caught | `caught` | In at least one window the query matches, the match counts, and the logs had arrived in time or the platform cannot say |
| Excluded | `excluded` | The query matches only without the workspace's other exclusions |
| Too late | `too_late` | The query matches now, and would not have when the live rule looked |
| Not proven | `not_proven` | A match names the machine, but the rule also matched in the quiet run, or another attack is in the window |
| Missed | `missed` | The logs arrived, every answer was complete, and nothing matches |
| Trace not seen | `trace_not_seen` | Nothing matches, and an event that a step should leave is absent although other events of the machine arrived |
| No logs | `no_logs` | No event of the machine reached the datasets that the rule reads |
| Unclear | `unclear` | The query matches, and the match names no host, address, account or run |
| Did not run | `did_not_run` | No machine fits, the connection failed, or a command failed |
| Not covered | `not_covered` | No approach detects this procedure, or no rule implements the approach |
| Cannot check | `cannot_check` | The platform has no query check, an answer was incomplete, or it is unknown whether the logs arrived |
| No commands | `no_commands` | The procedure has no `command`, or no `cleanup` |

- A procedure's line in the report shows the best result of its rules, in the order Caught, Too late,
  Excluded, Not proven, then the others.
- `caught` MUST carry `arrival_checked`, and `basis: estimated` on a platform where a backtest is estimated.
- A simulation MUST NOT change coverage. Coverage stays what an approach claims. A report shows both.
- Each trace that names a log is looked for in the dataset that should hold it, also when no rule exists. A
  trace that was seen proves the dataset for that machine and date. One that was not seen MUST NOT change
  the visibility files.
- `--record` writes the logs of a run as a rule's unit test (RFC 0046), with names, addresses and accounts
  replaced by example values.

| Exit | Code | When |
|-----:|------|------|
| `0` | | Every claimed procedure that was due was caught |
| `1` | `simulation_failed` | At least one `missed`, `excluded`, `too_late`, `not_proven` or `trace_not_seen` |
| `1` | `simulation_incomplete` | No failure, but a `no_logs`, `unclear`, `did_not_run` or `cannot_check`, or an overdue procedure |
| `2` | `usage_*` and configuration codes | The run could not start |

### 8. The exclusions of the range

The **range** is every machine in `simulation.toml`. Its activity must never raise an alert, so opentide
generates `.opentide/configurations/exclusions.generated.toml`:

```toml
# Written by `opentide generate exclusions` from simulation.toml. Do not edit.
[[exclusions]]
name = "range-win-lab-01-host"
reason = "Test machine win-lab-01 in simulation.toml"
owner = "detection-lab"
conditions = { tenants = ["sentinel/lab"] }

[[exclusions.match.entities]]
entity = "Host"
is = ["WIN-LAB-01", "win-lab-01.lab.example"]
```

Each machine has one entry for each kind that its `seen_as` holds: `-host`, `-ip`, `-account`. An address is
an `IP`. A text with `@` or `\`, or one that starts with `arn:`, is an `Account`. Everything else is a
`Host`.

**The query that CI runs** MUST be the one a deploy would send, with every exclusion except those of the
range. It is read-only. `opentide drift` covers that the deployed rule is switched on and unchanged. Whether
the platform then delivers the alert is not tested.

**Amendment to [exclusions](../specs/exclusions.md) 1.0**, which becomes 1.1
([opentide#4470](https://github.com/opentidehq/opentide/issues/4470)):

- `match.entities` is a list of conditions whose `field` is replaced by `entity`, a kind of RFC 0050. It
  compiles to the columns that the rule's entity map gives that kind, in any role, joined by *or*. A null
  column MUST NOT exclude, as today.
- An entry with `match.entities` applies to every platform of its `tenants`. There a tenant is written
  `<platform>/<tenant>`, because two platforms may have a tenant of one name.
- `source` gets a third value, `lab`, for the generated file. An entry of this source has no `expires`, and
  needs neither `rules` nor `flags`. The hygiene job leaves it alone.
- All three homes share one namespace, and `range-` is reserved for the generated file.
- A rule or platform that cannot take a `lab` entry deploys without it, with a warning. For every other
  entry that stays an error.
- A change to the generated file selects rules as a change to `exclusions.toml` does, and
  `max_changed_rules` counts them.
- `opentide backtest` can leave out the entries of one source.

| Platform | Range exclusion | Query check |
|----------|-----------------|-------------|
| `sentinel`, `microsoft_defender`, `splunk`, `crowdstrike`, `exabeam`, `google_secops`, `graylog` | yes | yes |
| `sentinel_one` | yes | estimated |
| `elastic` | yes, except machine learning rules | yes, except machine learning rules |
| `datadog` | addresses only | estimated, except learned baselines |
| `carbon_black_cloud` | numbers only, such as a device id | estimated |
| `harfanglab` | Sigma yes, YARA no | no |
| `sysdig`, `bitdefender` | no | no |

This follows from the exclusions spec and from what `backtest` supports. None of it was tried on a tenant.
Where the exclusion is not possible, the logs of the test machines SHOULD go to a test tenant.

**Validation.** `opentide validate` compares the file with what `simulation.toml` gives. `opentide generate
exclusions`, also part of `opentide generate`, writes it, and the editor offers that as a quick fix.

| Code | Level | When |
|------|-------|------|
| `range_exclusion_stale` | error | The generated file is not what `simulation.toml` gives |
| `range_name_duplicate` | error | Two machines have the same slug |
| `simulation_host_key` | error | `host_key` is missing or is not a public key |
| `simulation_tenant_unknown` | error | A tenant is not configured |
| `simulation_placeholder` | error | An unknown `{{…}}`, or a value that section 1 does not allow |
| `simulation_command_syntax` | warning | The command does not parse in the procedure's shell |
| `simulation_no_machine` | warning | No machine fits a procedure that has a `cleanup` |
| `simulation_policy_unreachable` | warning | `every` cannot be kept with `budget`, going by the recorded durations |
| `range_exclusion_unreachable` | warning | A rule maps no host, address or account, or its query drops the column |
| `range_exclusion_unsupported` | warning | The rule's platform cannot take the entry |

Commands are parsed offline with two Rust parsers, `shuck-parser` for Bash, Zsh and sh, and `pwsh-parser`
for PowerShell. There is no tree-sitter, and nothing for `cmd`. `--dry-run --remote` asks the shell of the
test machine to read each command without running it.

### 9. The command, CI and safety

```bash
opentide simulate                          # what the policy picks
opentide simulate --plan [--nights 14]     # what would run when, on which machine; contacts none
opentide simulate --threat <uuid>          # also --procedure, --objective, --rule
opentide simulate --dry-run [--remote]     # prints every command and runs none of the procedure
opentide simulate identify [<machine>]
```

`opentide setup ci --simulate` writes a job, `simulation`, for GitHub, GitLab and Azure. It follows the
[drift job](../specs/workspace.md#drift-job): on a schedule or by hand, on the default branch only, with a
protected environment that holds the SSH key and a read-only account of each platform. It keeps one issue,
labelled `opentide-simulation`, which closes itself when nothing fails. After a merge it also runs the
procedures that the merge changed, and those that a changed rule claims.

- A pull request MUST NOT start a simulation, and the key MUST NOT be readable from one. A pull request only
  validates, prints the commands that would run, and replays recorded logs.
- In CI, commands MUST come from the tip of the default branch. On a person's computer they come from that
  person's checkout.
- A command MUST NOT be sent to a machine until the applied-exclusions record shows the machine's range
  exclusion on every rule and tenant that can take it.
- The cleanup MUST be tried after a failure and after a timeout. When it fails, the machine is reset. When
  that fails too, or there is no `reset`, the machine MUST NOT be used for another unit until a person has
  released it with `opentide simulate release <machine>`.
- One run at a time on each machine, held by the lock of [section 4](#4-the-night).
- The report keeps only the first lines of a command's output, and prints text that comes from a machine or
  a log as escaped code.
- Between runs, the job MUST list what the rules match on test machines outside the minutes of a run, since
  no alert would show an intruder there.
- The MCP server offers no tool that starts a simulation. It reads results.

opentide cannot tell a test machine from a production one. A production server in `simulation.toml` would be
attacked, and its alerts would stop. The generated exclusion in the same pull request makes that visible.

### 10. What must be proved

Four decisions meet the scope rules for [Verus](https://github.com/opentidehq/opentide/blob/development/.agents/skills/verus/SKILL.md):
an exact specification, a quiet and costly failure, and histories or inputs that no list of tests covers. An
inventory of 132 opentide fixes from 17 to 23 December 2026 found the same kinds of faults: a history of runs
that nobody listed, an incomplete answer read as "not there", and a report of something that did not happen.

Each is a pure function in `crates/opentide-compile/src/simulate/`. The implementation MUST have at least the
contract below. Everything that connects, sends or queries calls these functions and MUST NOT decide by
itself.

We wrote the contracts out in Verus with small implementations, on a model where texts are numbers. Verus
0.2026.11.29 proves all of it. We then broke the implementations in eighteen ways, one at a time, such as
ignoring a missing cleanup or counting a late log, and Verus refused all eighteen. The model is in
[specifications#334](https://github.com/opentidehq/specifications/issues/334). It shows that the contracts
can be met, not that shipped code meets them.

#### 10.1 The gate (`gate.rs`)

> **No command reaches a machine unless its procedure has a cleanup, the run is trusted, and the machine owes
> no cleanup to another unit.**

```rust
pub open spec fn admissible(c: Case) -> bool {
    &&& c.has_cleanup
    &&& c.trusted_source                 // section 9: the default branch's tip, or a person's own checkout
    &&& !c.from_pull_request
    &&& c.host_key_matches
    &&& (c.exception_possible ==> c.exception_deployed)
}

pub enum Event {
    Sent { unit, procedure, owes: bool },   // `owes` is false only for `cleanup: none`
    Cleaned { procedure },                  // the cleanup command succeeded; never for `cleanup: reset`
    Reset,                                  // the machine was restored, or a person released it
}

/// What a machine still owes: a fold over its whole history. `Sent` adds a debt when it owes,
/// `Cleaned` removes those of its procedure, `Reset` removes all.
pub open spec fn owed(log: Seq<Event>) -> Seq<Debt>;

pub open spec fn may(c: Case, log: Seq<Event>, unit: u64) -> bool {
    admissible(c) && forall|i: int| 0 <= i < owed(log).len() ==> owed(log)[i].unit == unit
}

fn may_send(&self, c: &Case, unit: u64) -> (r: bool)
    requires self.wf(),                                  // self's debts are owed(self.log)
    ensures  r == may(*c, self.log@, unit);

fn record(&mut self, e: Event)
    requires old(self).wf(),
    ensures  final(self).wf(), final(self).log@ == old(self).log@.push(e);
```

The theorem on top: in every history in which each `Sent` passed `may_send`, of any length, every command
sent belongs to a procedure with a cleanup, and none to a pull request. The function that writes to the SSH
connection MUST take a permit that only `may_send` can create, so that no second path exists. The debts are
the folders that remain on the machine (section 4), so that they outlive the run even when the job is killed.
`Sent` is recorded before the command goes out, and the folder is written before that.

#### 10.2 The range (`range.rs`)

> **The generated exclusions cover every name of every test machine on its tenants, and nothing else.**

```rust
fn exceptions(ms: &Vec<TestMachine>) -> (r: Option<Vec<Entry>>)
    ensures
        r is Some <==> slugs_differ(ms@),
        r matches Some(es) ==> names_differ(es@)
            && forall|t: Tenant, k: Kind, x: Text|
                excepted(es@, t, k, x) <==> in_range(ms@, t, k, x);

// in_range: some machine has t among its tenants and x, of kind k, in seen_as
// excepted: some entry of kind k has t among its tenants and x among its values
```

Left to right, no other machine is ever silenced. Right to left, no test machine is forgotten. `Tenant` is
the pair of platform and tenant, and `Text` compares in lower case. `validate` compares the file with the
output of this function, so "stale" cannot mean anything else.

For the query that CI runs, `without_source(entries, lab)` MUST ensure
`r@ == entries@.filter(|e| e.source != lab)`: the range's entries go, and no other entry goes with them.

#### 10.3 The result (`verdict.rs`)

> **"Caught" is never said for a match that is not proven to come from the attack, nor for a log that is known
> to have come too late. "Missed" is never said when something was not checked.**

```rust
/// Matches of one window that belong to the attack's minutes (section 6).
pub struct Count { by_run_id, by_machine, untied }

pub struct Window {
    complete: bool,        // every page of the answer was read
    now: Count,
    then: Option<Count>,   // over the logs that had arrived; None: the platform has no time of arrival
    alone: bool,           // no other attack that this rule claims lies in the window
}

pub open spec fn proven(c: Count, alone: bool, quiet: Option<bool>) -> bool {
    c.by_run_id > 0 || (c.by_machine > 0 && alone && quiet == Some(false))
}

pub open spec fn alerted(w: Window, quiet: Option<bool>) -> bool {
    proven(w.now, w.alone, quiet)
        && (w.then matches Some(c) ==> proven(c, w.alone, quiet))
}

pub open spec fn caught(f: Facts) -> bool {
    f.ran && exists|i: int| 0 <= i < f.windows.len() && alerted(f.windows[i], f.quiet)
}

pub open spec fn missed(f: Facts) -> bool {
    &&& f.ran && f.logs == Logs::Arrived && !f.trace_missing && f.windows.len() > 0
    &&& forall|i: int| 0 <= i < f.windows.len() ==>
            f.windows[i].complete && !any_match(f.windows[i].now)
    &&& f.bare_complete && !any_match(f.bare)          // without the workspace's other exclusions
}

fn verdict(f: &Facts) -> (v: Verdict)
    ensures
        v == Verdict::Caught    <==> caught(*f),
        v == Verdict::Missed    <==> missed(*f),
        v == Verdict::DidNotRun <==> !f.ran,
        v == Verdict::TooLate   ==> exists|i: int| 0 <= i < f.windows.len()
            && proven(f.windows[i].now, f.windows[i].alone, f.quiet) && f.windows[i].then is Some,
        v == Verdict::NoLogs    ==> f.logs == Logs::NoneArrived;
```

`quiet` is `None` when there was no quiet run, and then a tie by machine proves nothing. The equivalences
matter in both directions: a function that always answered "Unclear" would never lie, and would be useless.

#### 10.4 The night's plan (`night.rs`)

> **A night keeps to its budget, keeps apart what one rule could join, and names everything it leaves out. What
> ranks first and fits always runs.**

```rust
pub struct Claim { rule, gap: u32, wide: bool }      // `wide`: the rule groups by something other than the machine
pub struct Due   { places: Vec<Vec<MachineId>>,      // the sets of machines it can run on
                   cost: u32, claims: Vec<Claim> }
pub struct Slot  { due: usize, place: usize, start: u64 }

/// `b` starts once `a` has ended, and once no rule that claims both can join them.
pub open spec fn before(d: Seq<Due>, a: Slot, b: Slot) -> bool {
    let near = share(machines(d, a), machines(d, b));
    &&& near ==> b.start >= end(d, a)
    &&& forall|x: int, y: int|
        0 <= x < claims(d, a).len() && 0 <= y < claims(d, b).len()
        && claims(d, a)[x].rule == claims(d, b)[y].rule && (near || claims(d, a)[x].wide)
        ==> b.start >= end(d, a) + claims(d, a)[x].gap
}
pub open spec fn apart(d: Seq<Due>, a: Slot, b: Slot) -> bool { before(d, a, b) || before(d, b, a) }

pub open spec fn sound(d: Seq<Due>, slots: Seq<Slot>, budget: u64) -> bool {
    &&& forall|s: int| 0 <= s < slots.len() ==> exists_at(d, slots[s]) && end(d, slots[s]) <= budget
    &&& forall|a: int, b: int| 0 <= a < b < slots.len() ==>
            slots[a].due < slots[b].due && apart(d, slots[a], slots[b])
}

fn night(d: &Vec<Due>, budget: u64) -> (r: (Vec<Slot>, Vec<usize>))   // planned, left out
    requires budget <= u32::MAX,                                      // seconds, for attacks alone
    ensures
        sound(d@, r.0@, budget),
        forall|i: int| 0 <= i < d.len() ==> (planned(r.0@, i) <==> !listed(r.1@, i)),
        forall|i: int| 0 <= i < d.len() && listed(r.1@, i) ==> no_room(d@, r.0@, budget, i);

// no_room: with only units that rank before it in place, there is no place and no start inside the budget
//   at which it would be apart from them
```

`d` is in the policy's order. `gap` and `wide` come from the lowered query, `cost` from the record. `no_room`
keeps the function from leaving everything for tomorrow, and from letting a lower rank push out a higher one.
It follows, and is proved, that the unit which ranks first always runs when it has a place and fits the budget.
`parallel` is met by offering at most that many machines.

The same `apart` decides during the night whether a unit may start at the real time.

#### What is not proved

The proofs take these as given. They are held by tests, by the lab trial and by the report's own wording:

- that a command is harmless, and that a cleanup which reports success has cleaned up;
- that a marker's arrival means that earlier events have arrived ([section 5](#5-when-the-query-runs));
- that `seen_as` and the rule's entity map name the right things;
- that a platform answers a query as its live rule would, and how each vendor compiles an exclusion;
- SSH, the shells, and time on the test machine, which the markers only measure.

### 11. Affected files on acceptance

- `specs/simulation.md`: sections 2 to 9 as normative text, with the JSON report and every code.
- `specs/objects/threat-2.0.md`: section 1, together with RFC 0049.
- `specs/exclusions.md`: 1.1, the amendment of section 8.
- `specs/workspace.md`: the job, the generated file and the record. `specs/configuration.md`: `simulation.toml`.
- `specs/validation.md`: the codes.
- `specs/backtest.md`: leaving out the entries of one source.
- `schemas/`: `simulation.config.1.0` and `simulation.state.1.0`.
- `fixtures/`: machines files with the exclusions they give, and facts with the result they give.

The proposed order: a lab trial with one Windows and one Linux machine, then validation and `--dry-run`, the
four functions with their proofs, the runner, the generated exclusions, the query check, and last the policy
and `--record`.

## Drawbacks

- This is remote code execution by design. Whoever can merge a command can run it in the lab.
- Rules no longer watch the test machines. An intruder there, or an attack from outside on one of them,
  raises no alert, and shows only in the nightly list. The range must not be able to reach production.
- Somebody has to keep the machines and their logging alive.
- SSH does not reproduce everything. In a draft of commands for 21 procedures, four need a desktop or a real
  implant. A command also starts under the SSH server, so a rule that expects Word as the parent process sees
  `sshd.exe`, unless the command arranges its own parent.
- Endpoint protection may stop a command. That is reported as "Did not run", which undersells it.
- The nightly job writes its record to the default branch.

## Alternatives

- **A `simulations` list beside the steps.** For the 21 procedures it needed 119 lines where commands on the
  steps need 47, and it repeats the steps.
- **Wait for the real alert, then close it.** It needs the right to change alerts, puts test alerts in front
  of analysts, and two platforms offer no documented way to close one. Running the query needs only reading.
- **Exclusions that people write.** They would be forgotten for a new machine. Generated ones can be checked.
- **A gateway in the lab.** `connect` does the same with what cloud providers already offer.
- **A fixed list of simulations for each night.** Somebody would have to maintain it, and nothing would say
  what it leaves out.
- **A limit on the number of procedures.** One may take five seconds and another five minutes with a reset.
  The CI job is limited in time, so the policy is too.
- **One CI job for each machine or procedure.** Each would wait for its own logs, and none would know what the
  others attack, so attacks could mix. One job can hold many connections.
- **Several units at once on one machine.** Faster, but a match could not be tied to one of them.
- **A fresh container or virtual machine for each test.** It has no enrolled endpoint agent, and starting one
  takes longer than most attacks.
- **Atomic Red Team as the format.** Its tests are ordered by ATT&CK technique and check no rule. A command
  can still be copied from there, with a `tests` relation to the source.
- **PowerShell Remoting, AWS and Azure Run Command, a signed-in desktop.** Possible later. A shell over SSH
  already starts cloud tools, Kubernetes and attack tools.
- **Tree-sitter for the shells.** Too heavy for a helper.

## Unresolved questions

1. **The defaults of the policy.** `every = "7d"` and `budget = "3h"`. Position: keep them. In the example of
   section 4 the smallest lab then just tests everything within a week, and the job fits GitHub's runners.
2. **The record.** Whether the nightly job may commit its record, or must open a pull request as RFC 0047
   lets a team choose. Position: commit. The record holds no judgement that needs a review.
3. **Windows and cloud logs.** What they call a machine, how late they arrive, and whether markers keep their
   order there. Position: the lab trial decides, and section 5 changes with it.
4. **Kinds in `seen_as`.** Whether telling a host from an account by its form is enough. Position: yes, with
   an explicit table by kind if the trial finds a name that is read wrongly.
5. **The limits** `2m` and `30m`. Position: first guesses, to be set after the trial.
6. **The parsers.** Both are young, at version 0.2, and were read but not compiled. `pwsh-parser` asks for
   Rust 1.97, and opentide promises 1.95. Position: try both before the editor support is built. Nothing else
   depends on them.

## References

- Issue: [specifications#334](https://github.com/opentidehq/specifications/issues/334)
- Recorded attacks: [CAM-LDS](https://zenodo.org/records/18861762)
- Microsoft: [scheduled rules and ingestion delay](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay), [Azure Bastion native client](https://learn.microsoft.com/en-us/azure/bastion/native-client)
- AWS: [SSH through Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-getting-started-enable-ssh-connections.html). Google: [TCP forwarding with IAP](https://cloud.google.com/iap/docs/using-tcp-forwarding)
- OpenBSD: [`ssh_config`, `ProxyCommand`](https://man.openbsd.org/ssh_config#ProxyCommand)
- Limits of CI jobs: [GitHub](https://docs.github.com/en/actions/reference/actions-limits), [GitLab](https://docs.gitlab.com/ci/pipelines/settings/), [Azure Pipelines](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/phases)
- Prior art: [Threatest](https://github.com/DataDog/threatest), [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), [Stratus Red Team](https://github.com/DataDog/stratus-red-team), [Splunk Attack Range](https://github.com/splunk/attack_range)
