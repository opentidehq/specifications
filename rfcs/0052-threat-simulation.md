# RFC 0052: Threat simulation

- **RFC:** 0052
- **Title:** Threat simulation: run a threat's procedures on test machines over SSH, and check which rules would have caught them
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-23
- **Extends:** question 1, adds `specs/simulation.md`
- **Spec:** on acceptance: `specs/simulation.md` (new), and the files of [section 11](#11-affected-files-on-acceptance)
- **Issue:** [specifications#334](https://github.com/opentidehq/specifications/issues/334)
- **Depends on:** [RFC 0049](0049-threat-model-2.0.md) (`threat::2.0`, procedures), [RFC 0050](0050-objective-model-2.0.md) (approaches, the entity map, what a rule claims) and [RFC 0051](0051-visibility-2.0.md) (datasets, assets, `delay`), all drafts, [RFC 0045](0045-detection-mir.md) (the lowered query) and [RFC 0025](0025-exclusions-on-every-platform.md) (exclusions). This RFC cannot be accepted before the first three.
- **Related:** [RFC 0046](0046-rule-unit-tests.md) (rule unit tests) and [RFC 0047](0047-visibility-check-and-sync.md) (visibility check), both drafts, [RFC 0048](0048-linting.md) (levels of findings), [RFC 0023](0023-backtesting-and-alert-budgets.md) (schedules and what counts as an alert), [RFC 0024](0024-drift-detection.md) (drift)

## Summary

A procedure of a threat MAY carry the commands that reproduce it. `opentide simulate` connects to a test
machine over SSH, runs those commands, cleans up, and waits until the logs have arrived. It then runs the
query of every rule that claims to detect the procedure, and says which rules would have raised an alert.

It works from CI, on the default branch, on a schedule that the user sets there. A policy says how old a
result may be and how long a night may take. opentide picks what is due and attacks different machines at
the same time. A pull request never starts a simulation. opentide generates a standing exclusion for the test
machines, on every rule that can take one. When some rule cannot, a setting says whether the machine is left alone,
the default, or attacked anyway. The vendor's own detections can always alert.

Four decisions MUST be proved in Verus: when a command may be sent, what the generated exclusions cover, what
a result says, and what a night leaves out ([section 10](#10-what-must-be-proved)).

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

These fields belong to `threat::2.0`. No release registers it yet, so they are part of its first form: the
fields of RFC 0046 and RFC 0049 to 0052 are accepted together. What `opentide simulate` does with them ships
later.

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
| `steps[].machine` | string | no | The label of another machine. The step runs there. For a step without a `command`, its traces appear there. |
| `cleanup` | string, map[surface, string], `reset` or `none` | to run | Undoes the procedure. `reset` restores the whole machine. `none` says that nothing is left behind. |
| `setup` | string or map[surface, string] | no | What must exist before the attack. It is not part of the attack. |
| `shell` | `powershell`, `cmd`, `bash`, `zsh`, `sh` or `none` | no | The language of all commands of the procedure. Default: PowerShell on Windows, Bash on Linux, Zsh on macOS. `none` sends each line as it is, for a network device. |

- A procedure without `cleanup` MUST NOT run. Its commands are documentation.
- The field is `machine` and not `on`, because a YAML 1.1 parser reads the key `on` as `true`.
- Whatever is shared, by STIX, MISP or an attached YAML file, keeps `command` as text and MUST NOT hold
  `setup`, `cleanup` or `machine` (RFC 0049). A threat that is imported therefore cannot run until somebody writes
  a cleanup for it.
- In a threat of kind `technique` or `tool`, each procedure runs and cleans up by itself. In a `malware` or
  `campaign`, all procedures are one **unit**: they run in file order on one machine and clean up in
  reverse order at the end, so that a rule which correlates them has something to join. A procedure of a unit
  that has no `cleanup` is left out and named. The others run.

A unit runs on one **main machine**. A procedure **touches** the main machine, one machine for each label in
its `machine` fields, and the machine of `{{target.host}}`.

- A label means the first machine in file order that has it, is not the main machine and shares a tenant with
  it. When there is none, the result is "Did not run".
- `setup` and `cleanup` run on the main machine and MUST undo what the steps did on every machine touched.
- A **debt**, a cleanup that is still owed, is recorded on each machine touched. A cleanup that succeeds pays
  it on all of them. When it fails, all of them are reset.
- The checks before a command cover every machine touched.

A command **failed** when the shell could not start it, the connection broke, it ran into `timeout`, or it
ended with a status other than 0. A step that is expected to fail, such as a refused sign-in, ends its own
command with success (`; exit 0`, `|| true`). After a failure opentide sends no further step of the unit and
starts the cleanup. A cleanup succeeded when it ended with 0 in time.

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
real_alerts = "avoid"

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
tenants = ["sentinel::lab"]
reset = "./lab/restore-snapshot.sh win-lab-01"
```

| Key of a machine | Required | Description |
|------------------|----------|-------------|
| `name` | yes | Unique. Its slug, `[a-z0-9-]` and at most 48 characters, is unique too. |
| `host`, `user`, `key` | yes | How to connect. `key` is a secret reference, never a key. A certificate is allowed. |
| `host_key` | yes | The machine's public key, or that of the authority that signs its keys. |
| `connect` | no | A command that carries the connection ([section 3](#3-the-connection)). |
| `labels` | yes | What the machine is: values of `surface`, which procedures are matched with, and labels of your own. |
| `asset` | no | The asset of the visibility files (RFC 0051) that this machine stands in for. |
| `seen_as` | yes | Every name, address and account that logs use for this machine, and for no other. |
| `tenants` | yes | `<platform>::<tenant>`: where its logs go. Rules are checked there and nowhere else. Each MUST accept `RELEASE` ([section 8](#8-the-exclusions-of-the-range)). |
| `reset` | no | A command on the runner that restores the machine. |
| `real_alerts` | no | Overrides the setting of the range for this machine ([section 8](#when-a-rule-cannot-take-it)). |

| Key of `[simulation]` | Default | Description |
|-----------------------|---------|-------------|
| `owner` | required | The owner written into the generated exclusions |
| `timeout` | `2m` | The longest time for one command |
| `wait` | `30m` | The longest wait for logs, once a run |
| `real_alerts` | `avoid` | What to do with a machine while a rule that sees it cannot take its exclusion. `avoid`: leave it alone. `allow`: attack it, and accept the real alerts ([section 8](#when-a-rule-cannot-take-it)) |
| `real_alerts_from` | `[]` | UUIDs of rules whose real alerts are accepted on every machine, also under `avoid` |

`opentide simulate identify` fills `seen_as`. It signs in to each machine and writes what the machine itself
reports: its names, its addresses and the account it is signed in with. It then leaves a
[marker](#5-when-the-query-runs), finds it in each dataset and reads what that log calls the machine. A value
found only in a log is printed with its dataset and column, and a person adds it.

- Some platforms compare names letter for letter. When a log writes a name of the machine in other letter case,
  `identify` adds that spelling too.
- It also writes `real_alerts = "avoid"` into `[simulation]` when the key is not there, so that the default stands in
  the file and can be changed in review.

- For every value it writes, `identify` MUST ask each dataset whether records of the last 7 days that name
  another machine carry it too. When one does, or a question got no answer, it MUST NOT write the value, and
  says why.
- This matters because every rule stops watching what `seen_as` holds. In seven recorded attack runs on Linux
  ([CAM-LDS](https://zenodo.org/records/18861762)), all 936 network alerts about an attacked machine named the
  firewall as the host. Writing that name would have switched off every rule for the firewall. The address
  that an office shares, or a shared account, is the same trap.

### 3. The connection

- opentide MUST use the OpenSSH client of the machine it runs on. It has no SSH library. It MUST pass `-F none`,
  so that a person's own SSH settings change nothing, and MUST refuse a `host` or `user` that starts with `-`.
- The host key MUST match `host_key`. It MUST NOT be accepted on first sight.
- Agent, port and environment forwarding MUST be off. A CI secret MUST NOT reach a test machine. The key is
  written to a file that only its user can read, and removed at the end.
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

- **Claims** is RFC 0050's `claims_object`: a rule claims what an approach it implements detects or, for a
  correlation, what one of its approaches detects. Naming a threat does not claim its procedures.
  `opentide simulate` says how many rules claim no procedure.
- A rule that reaches a procedure only through a correlation is judged only in a unit that runs a procedure of
  each approach the correlation needs. Elsewhere it is "Cannot check".
- A machine **fits** when one of its labels is a `surface` value of the procedure, else of its threat, or lies
  below one (`OS::Windows::Desktop::11` lies below `OS::Windows`), when every map of commands has an entry for
  it (the longest key that holds decides), and when it shares a tenant with a rule that claims the procedure.
  A unit needs one main machine that fits all of its procedures.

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
- The length of a unit covers setup, steps, cleanup and the longest reset among its machines. It is the last
  measured time. For a first run it is the sum of its timeouts, at most a tenth of the attack time.

`every = "1d"` therefore means everything every night, as far as the budget goes. `every = "7d"`, the default,
means that each result is at most a week old. When that cannot be kept, the report lists what is overdue.

#### What runs at the same time

- **Different machines attack at the same time.** One CI job holds all the connections. It mostly waits, so
  one runner is enough.
- **One machine runs one unit at a time.** Two attacks at once could not be told apart, and one cleanup could
  undo the other attack.
- **Machines that fit the same procedures are a pool.** Whichever is free first takes the next unit. A second
  machine of a kind shortens the night, with no change to the policy. Between equals, file order decides.
- **A unit that needs two machines**, because of a step with `machine` or `{{target.host}}`, holds both.
- **Units that one rule claims stay apart** by a `gap`, so that the rule cannot join two attacks into one
  alert. Attacks of earlier nights count too, from the record.
- **All attacks first, then one wait, then all queries.** Each rule is queried once for all of its windows,
  within the limits that `opentide backtest` already keeps for each platform.

`gap` is one minute for a rule that judges each event alone. For any other it is the longest reach back in the
lowered query (RFC 0045): the largest of the run's window, a sequence's span, and any window or join inside.

It applies between units that share a machine. It applies between all machines when the rule is **wide**. A rule
is not wide only when all of this holds in its lowered query:

- Every node that puts rows together has a **machine key**. For a `group`, `window`, `session`, `scan` or `keep`, that
  is one of its keys. For a `join` it is one pair of `on`, and for a `sequence` one position in every step's `by`,
  because keys match by position: a host on the left and a host on the right in two different pairs still join two
  machines. An alert that is raised for each group needs one too.
- A machine key is a plain field on every side, and a copy, by `copied_from`
  ([section 10.5](#105-what-this-needs-from-opentide-mir)), of a source column that holds an identifier of `Host` or
  `IP`. It is the same identifier on every side, since a name never equals an address. The entity map says what the
  source column holds, through an output column that is a copy of it, or RFC 0051's `columns.<name>.entity` does.
- `missing_key` is not `same`, and `list_key` is `whole` or `missing`.
- No limit lets one machine's rows change what another's give: no `max_groups` on a `group`, no `keep` whose `past` is
  `fail` or `off`, and no trigger, deduplication or cap of the alert that reaches across machines.
- There is no `path`, `apply`, `fill`, box, or plan inside a predicate or term.

Everything else is wide. No crate computes the lowered query or `copied_from` yet, and some languages may never
lower. Until then, every rule that puts rows together is wide. A rule that does not lower is wide too, with its whole
lookback as the reach.

A rule can reach back so far that its procedures cannot be kept apart: its reach, times the number of procedures
it claims, is longer than their shortest `every`. Distance does not help there, so its `gap` is one minute, and
only the run's id can tie a match to one attack. `validate` names such rules (`simulation_reach`).

The plan is made before the first attack. When the night goes differently, a unit starts only while the same
conditions still hold for the times as they were, and only when it would still end inside the budget. A machine
that fails drops out, and its units go to another one that fits, or stay due. [Section 6](#6-which-matches-count) judges by the real times, never by the plan.

#### Where it runs, and what each test leaves

| Where | What happens there |
|-------|--------------------|
| The CI job | Picks and plans, holds the SSH connections, waits, sends the queries, writes the report and the record |
| The test machine | Runs the commands of one unit at a time. It holds no key, no query and no opentide software |
| The platform | Receives the logs as always and answers read-only queries |

Every unit gets a **folder of its own** on each machine it uses, `opentide/<run id>/` in the home of the SSH
user. It is not in the system's temporary folder, because many rules look at programs that start from there.

- Each command starts in that folder, so a relative path in a command stays inside it.
- Before the first command, opentide writes into the folder on the main machine the unit's id, each procedure's
  UUID, its `{{run}}` and its cleanup. On the other machines it writes the id and the name of the main machine.
  When a folder cannot be written, nothing is sent.
- **How a command is sent.** opentide MUST pass it to the shell through standard input, never as an argument. The machine
  logs a shell's arguments, so a rule that searches for text would match opentide instead of the attack.
- **A reset waits for the logs.** It destroys what has not left the machine yet. opentide MUST send a marker
  ([section 5](#5-when-the-query-runs)) and wait for it, for `wait` at most, before it resets a machine that was attacked. When the marker
  does not arrive, the unit's results are "Cannot check", never "Missed", "Trace not seen" or "No logs".
- After a cleanup or reset that succeeded, the folders are deleted. A folder that remains is a debt of the
  machine ([section 10.1](#101-the-gate-gaters)), and needs no record elsewhere.
- **When the job is killed**, the next run finds the folder and pays first: it runs the cleanup from there, on
  the machine that holds it. When that fails, or a command may still be running, it resets. When neither
  works, the machine is not used.

**The lock.** `opentide/lock/` is created in one step at the start of a run, on every machine, and names the run.
While it exists, no other run uses the machine, whether from CI or from a person's computer.

- A run may take over a lock only when it is older than that run's `budget` plus the 30 minutes for cleaning
  up, by the clock of the test machine, which also dated the folder.
- The run that lost it may still be alive. A run MUST read the lock again before every unit, and MUST stop when
  it names another run. The one that takes over MUST first end what the old run left running, or reset.
- A reset may bring back a state without a lock. The run then takes the lock again, or stops when another has it.

**A device without a shell.** A procedure with `shell: none` runs only on a machine that has a `reset`. Such a
machine has no folder and no lock, so only the scheduled job uses it, one job at a time, and resets it before
its first unit.

**A folder isolates files, and nothing else.** Services, registry keys, accounts and processes are the
machine's. That is why `cleanup` is required, and why `reset` exists. opentide does not start a container or a
virtual machine for each test: endpoint agents and audit logs belong to a real, enrolled machine. A team that
wants a fresh machine sets `reset`.

#### Before the first attack

opentide MUST check each machine: it answers, the host key matches, the lock is free or taken over, every debt is paid, and its
range exclusion is deployed. It reads the machine's clock over a connection that is already open, since opening one can take seconds, and
keeps the difference from the runner's. It reads the clock again after a reset, which can move it. It then
makes the quiet run ([section 6](#6-which-matches-count)).

**Dead logs.** opentide runs the check of RFC 0047 itself, in the same run, for the datasets that the claiming
rules read on the machine's tenants. When every dataset that a procedure needs is `silent` as a whole, the
procedure is not run, its result is "No logs", and it stays due. A silent kind or some silent machines do not
count, and neither does `cannot_say` or a check that is not built yet: an attack is a good way to find out.

**The other direction.** Records that name a test machine MUST NOT keep a dataset alive in that check
(RFC 0047). A trace that a simulation saw proves its dataset for that machine and that date.

#### What the policy exposes

| Key | Default | Question it answers |
|-----|---------|---------------------|
| `every` | `7d` | How old may a result be? |
| `budget` | `3h` | How long may a run take? The hard limit |
| `parallel` | every machine | How many machines may be attacked at once, for a lab whose link, licence or platform quota needs it |
| `reset` | `when-needed` | `nightly` also resets every machine that has a `reset` before the first attack |
| `[[overrides]]` | none | Which procedures need another `every`, or `"never"`? |

An override is chosen by `severity` (the threat's `assessment.severity`, not an alert's), `threats`, `procedures`, `surface` or `cleanup`, and resolves as in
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
| 1, 1, 1 | 151 | 7 nights |
| 2, 1, 1 | 209 | 5 nights |
| 4, 2, 1 | 353 | 4 nights |
| 8, 4, 2 | 384 | 4 nights |

So three machines keep the default promise of a week, just. One procedure at a time, each with its own wait of
30 minutes, would take more than 200 hours. More machines help until the last few procedures are left. Those
are claimed by one rule that groups over a day or more, and have to run on different nights. In these workspaces
5 of 325 rules reach back too far to be kept apart at all.

These numbers show how the plan behaves, not how long a real night takes. How long commands take, which share
of rules group (a quarter here) and how far they look back are guesses. With half of the rules grouping, the
first night tests 145 to 361. `opentide simulate --plan` answers this for a real workspace, without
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

`.opentide/states/simulations/<threat uuid>.json` (`simulation.state::1.0`) holds what the policy reads:

```json
{
  "schema": "simulation.state::1.0",
  "object_uuid": "00000000-0000-4000-8003-000000000052",
  "procedures": {
    "2b560980-d4c6-428c-963f-697e7e29938c": {
      "ran": "2026-12-22T04:31:07Z",
      "commands": "sha256:…",
      "seconds": 95,
      "left_out_since": null,
      "results": [
        { "rule": "00000000-0000-4000-8003-000000000010", "platform": "sentinel", "tenant": "lab",
          "query": "sha256:…", "result": "caught", "arrival_checked": true, "basis": "replayed",
          "date": "2026-12-22" }
      ]
    }
  }
}
```

It holds no output, no address, no machine and no debt. Which machine an earlier attack ran on is therefore
unknown, and opentide takes it to be any machine that fits. The nightly job writes the record through the
[production write-back](../specs/workspace.md#production-deployment-state), as the applied-exclusions record is,
and `opentide deploy replay-state` covers it. The commit MUST NOT start a pipeline. When it cannot be pushed, the
run fails, since opentide would not know what is due.

### 5. When the query runs

A fixed delay is too short or a waste. opentide leaves a **marker**, a harmless command with an id of its
own, before the first attack and after the last one.

- When the last marker is in a dataset, the attacks before it are taken to be there as well. opentide MUST
  then wait as long again as the marker took. In 1,576 recorded cases an earlier event of the same source
  arrived later ten times, by a hundredth of a second. That was one small lab.
- `delay` of the visibility files is the wait for a dataset that no marker fits, else the usual delay that
  `opentide sync` measured (RFC 0047).
- opentide MUST NOT wait longer than `wait`, both waits together.

A marker is a command, so it reaches process logs, and not every network or cloud log. Each dataset gets one
state:

| State | When |
|-------|------|
| *arrived* | The last marker is there and the second wait is over. Without a marker that fits: `delay` has passed since the last attack, **and** the dataset holds a record of the machine from after the attack began |
| *none* | `delay` has passed since the last attack, and the dataset holds no record of the machine since the first marker |
| *unknown* | Anything else |

A rule's logs have arrived when all datasets that it reads have, and none arrived when all are *none*. Otherwise
it is unknown.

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

1. **It belongs to the attack's minutes.** They run from the start of the procedure's first step to the start of
   the unit's next procedure, or of the first cleanup. Each machine
   writes by its own clock, so opentide converts the minutes to the time of every machine that the unit touches, also
   for the traces. For a match that may come from any of them, the minutes cover all of these times.
   - A match with the time of its event counts when that time lies in the minutes.
   - Any other match, such as a count per hour, counts when the same query over only the records of those minutes
     also returns a match with the same tie. Where a query cannot be limited to them, the match is untied.
2. **It is tied to the run**, in one of two ways:
   - **By the run's id.** The match holds the value of `{{run}}`.
   - **By the machine.** The match names a machine that the unit touches, by the same function that compiles the
     [exclusion](#8-the-exclusions-of-the-range), in any role. This counts only when the rule did **not** match
     the machine in the quiet run, and when the window holds no other attack that the rule could join with this
     one: on a machine that the unit touches, or on any when the rule is wide. A rule that judges each event
     alone joins nothing. Attacks of earlier nights, and ones that failed or were interrupted, count too.

For a rule on a correlation, the minutes are those of the whole unit, and the unit gets one result for that rule,
with `procedure: null`.

The **quiet run** happens once in a night, before the first marker: opentide signs in to each machine and does
everything a unit does except attack, the folder included. For each rule, the query then runs over the window
that ends at the first marker and starts at the sign-in or one lookback before it, whichever is earlier. The
answer is *yes* when a match names the machine, and *no* when none does and the answer was complete. Nothing can
be said when it was incomplete, or when an earlier attack that the rule claims lies in the window.

In one recorded attack, three rules matched the attacked machine, and all three had matched it in the quarter of
an hour before as well.

### 7. Results

One result for each procedure, rule and tenant. The table says what each means, and `verdict`
([section 10.3](#103-the-result-verdictrs)) which one it is when several could apply:

| Result | JSON | Meaning |
|--------|------|---------|
| Caught | `caught` | In at least one window the query matches, the match counts, and the logs had arrived in time or the platform cannot say |
| Too late | `too_late` | The query matches now, and would not have when the live rule looked |
| Excluded | `excluded` | The query finds the attack, proven as for "Caught", only without the workspace's other exclusions |
| Not proven | `not_proven` | A match names the machine, but the rule also matched in the quiet run, there was none, or another attack is in the window |
| Unclear | `unclear` | The query matches, and the match cannot be tied to a run or a machine |
| Missed | `missed` | The logs arrived, every answer was complete, and nothing matches |
| Trace not seen | `trace_not_seen` | As "Missed", and a trace that this tenant collects is absent |
| No logs | `no_logs` | No record of the machine reached the datasets that the rule reads, or they were silent before the run and the procedure was not sent (`ran: false`) |
| Did not run | `did_not_run` | No machine was usable, the connection failed, or a command failed |
| Not covered | `not_covered` | No approach detects this procedure, or no rule implements the approach |
| Cannot check | `cannot_check` | An answer was incomplete, it is unknown whether the logs arrived, or there is no query check here (`reason: no_query_check`) |
| No commands | `no_commands` | The procedure has no `command`, or no `cleanup` |

- A procedure's line in the report shows the best result of its rules, in the order of the table. It names the
  windows, such as "caught at 18 of 20", so that some late windows stay visible.
- `caught` MUST carry `arrival_checked`, and `basis: estimated` on a platform where a backtest is estimated.
- A simulation MUST NOT change coverage. Coverage stays what an approach claims. A report shows both.
- **Traces.** Only a trace for which RFC 0051 answers `yes`, on this tenant and asset, is looked for. The others
  are printed as not collected, and change no result. `locate` of RFC 0051 gives the dataset, the kind and the
  column. This happens also when no rule exists. A trace that was not seen MUST NOT change the visibility files.
- `--record` writes the logs of a run as a rule's unit test (RFC 0046), with names, addresses and accounts
  replaced by example values.

| Exit | Code | When |
|-----:|------|------|
| `0` | | None of the below. What was left out and is not overdue does not count |
| `1` | `simulation_failed` | At least one `missed`, `excluded`, `too_late` or `trace_not_seen`, also when another rule caught the procedure: a rule that claims it and misses it makes a false claim |
| `1` | `simulation_incomplete` | No failure, but a `not_proven`, `no_logs`, `unclear`, `did_not_run` or `cannot_check`, an overdue procedure, or a machine that still owes a cleanup |
| `2` | `usage_*` and configuration codes | The run could not start |

Five things MUST NOT change the exit code, because they would be the same every night: `not_covered`,
`no_commands`, a `cannot_check` with the reason `no_query_check`, a `not_proven` with the reason `reach`
(the rule reaches back too far, [section 4](#what-runs-at-the-same-time)), and a procedure that is left out for
`real_alerts`, overdue or not. When that leaves nothing at all to run, the run is `simulation_incomplete`: a job that
tests nothing is never green.

`opentide --json simulate` prints `command`, `status`, `failure`, `summary` (a count for each result) and:

- `results`: the entries of the record, each with `threat`, `procedure`, `machine`, `ran`, `reason` and `windows`
  (`caught`, `total`);
- `left_out`: `procedure`, `reason` (`no_room`, `lookback`, `machine_owes`, `dead_logs`, `real_alerts` or
  `no_machine`) and `overdue`. With `real_alerts` also `machines` and `rules`;
- `may_alert`: for each machine, whether it was `avoided` or `allowed`, and the `rules` that cannot take its exclusion,
  each with its tenant and the reason,
  and whether it was accepted by `real_alerts_from`;
- `outside`: what the rules matched on test machines outside a run ([section 9](#9-the-command-ci-and-safety)).

### 8. The exclusions of the range

The **range** is every machine in `simulation.toml`. Rules should not alert on it, so opentide
generates `.opentide/configurations/exclusions.generated.toml`:

```toml
# Written by `opentide generate exclusions` from simulation.toml. Do not edit.
[[exclusions]]
name = "range-win-lab-01-host"
reason = "Test machine win-lab-01 in simulation.toml"
owner = "detection-lab"
conditions = { tenants = ["sentinel::lab"] }

[[exclusions.match.entities]]
entity = "Host"
is = ["WIN-LAB-01", "win-lab-01.lab.example"]
```

Each machine has one entry for each kind that its `seen_as` holds: `-host`, `-ip`, `-account`. An address is
an `IP`. A text with `@` or `\`, or one that starts with `arn:`, is an `Account`. Everything else is a
`Host`. A bare account name is refused (`simulation_config`), since it would be read as a host.

**The query that CI runs** MUST be the one a deploy would send, with every exclusion except those of the
range. It is read-only. `opentide drift` covers that the deployed rule is switched on and unchanged. Whether
the platform then delivers the alert is not tested.

**Amendment to [exclusions](../specs/exclusions.md)**, in its next version
([opentide#4470](https://github.com/opentidehq/opentide/issues/4470)):

- `match.entities` is a list of conditions whose `field` is replaced by `entity`, a kind of RFC 0050. It takes
  only `is`, stands alone in its entry, and is allowed only in the two files, not in a rule.
- **What a kind means.** The conditions are joined by *or*, in any role, and a null column MUST NOT exclude, as
  today. Domain and suffix columns are never compared alone.

  | Kind | Compiles to the columns that the entity map gives |
  |------|---------------------------------------------------|
  | `Host` | `Host.name`, `fqdn`, `netbios_name`, `id`, `resource_id` |
  | `IP` | `IP.address`, `Host.ip` |
  | `Account` | `Account.name`, `upn`, `sid`, `id`. `DOMAIN\name` also means `Account.nt_domain` is `DOMAIN` and `Account.name` is `name`, in one row |

- **Where the filter goes.** An entity map names columns of the output, and an exclusion filters the input. The
  condition therefore compiles to the source fields that `copied_from` gives for the column, and only when
  `filter_moves` holds for it, or for both columns of `DOMAIN\name` together ([section 10.5](#105-what-this-needs-from-opentide-mir)). Otherwise, and until
  `opentide-mir` has both, there are two other places, tried in this order. When neither works, the rule cannot take
  the entry.
  1. **The log's own column.** RFC 0051's `columns.<name>.entity` says which column of a dataset holds an identifier
     of the kind. When every source node that the machine's logs can reach has one, the filter stands on each of them.
     It needs no entity map. The rule then runs as if the machine had sent nothing, so a count over all machines
     no longer includes it. It MUST NOT be used unless `grows` holds for the query
     ([section 10.5](#105-what-this-needs-from-opentide-mir)): a rule that looks for something missing, such as a host
     that stopped sending logs, would otherwise alert on the test machine for ever. This too needs the lowered query.
  2. **After the output**, where the platform allows that. There a filter can only remove rows.
- **Letter case.** Exclusions 1.0 compares without case, and refuses a platform that cannot. A `lab` entry MAY be compiled
  to an exact comparison there, with every spelling that `seen_as` holds. A spelling that is missing excludes too
  little and never too much, so the worst that follows is an alert from the lab.
- An entry with `match.entities` applies to every platform of its `conditions.tenants`, which is then required.
  There a tenant is written `<platform>::<tenant>`, because two platforms may have a tenant of one name.
- `source` gets a third value, `lab`, for the generated file, also in the plan, the JSON output and the language
  server. An entry of this source has no `expires`, and needs neither `rules` nor `flags`. The hygiene job
  re-arms it as it does others, never warns about its expiry and never removes it.
- `exclusions.state::1.1` allows the source `lab`, whose `expires` is null. For these entries it changes what the
  digest is taken over. In 1.0 that is `match`, or `raw` and `let`. For a `lab` entry it is the compiled condition of
  each rule and tenant, because a changed entity map changes the query and not the entry.
- All three homes share one namespace, and `range-` is reserved for the generated file.
- A rule or platform that cannot take a `lab` entry deploys without it, and `validate` reports
  `range_exclusion_unsupported`. For every other entry that stays an error.
- A change to the generated file selects rules as a change to `exclusions.toml` does. A rule whose only change is
  a `lab` entry does not count toward `max_changed_rules`, because the first machine of a tenant touches every
  rule there. The deploy prints how many there were. A rule with a `lab` entry and any other change still counts,
  and a test MUST hold that.
- `opentide backtest` can leave out the entries of one source. Unit tests (RFC 0046)
  leave out `lab` entries, as the query that CI runs does. `opentide prove` (RFC 0040) does not: a `lab` entry is deployed for
  good, so the proof holds it to what it covers like any entry of a file
  ([contracts](../specs/contracts.md#exclusions-and-the-proof)). A verdict that only `lab` entries narrow reads `proved outside range`, and needs no approval.
- A rule that alerts on something missing, too few or new refuses an entry that could add alerts
  (`exclusion_adds_alerts`), a `lab` entry too. Generation MUST leave such a rule out of the entry rather than
  stop its deploy, and MUST list it: that rule can alert on the range.

**Every tenant of a machine MUST accept `RELEASE`**, else `validate` reports `simulation_tenant_not_recorded`. On a
tenant that takes only `PREVIEW` no applied-exclusions record is kept, so opentide could never know that the
exclusion is there. A test tenant for simulations is therefore one that rules are released to.

| Platform | Range exclusion | Query check |
|----------|-----------------|-------------|
| `sentinel`, `microsoft_defender`, `splunk`, `crowdstrike`, `exabeam`, `google_secops`, `graylog` | yes | yes |
| `sentinel_one` | yes | estimated |
| `elastic` | yes. Machine learning rules: not yet (1) | yes, except machine learning rules |
| `datadog` | addresses, and names in an attribute by exact spelling. Names in a tag: unverified | estimated, except learned baselines |
| `carbon_black_cloud` | by number, such as the device id | estimated |
| `sysdig` | not yet (2) | no |
| `harfanglab` | Sigma yes, YARA no | no |
| `bitdefender` | no (3) | no |

1. Kibana filters the anomalies of such a rule by its exception lists
   ([`ml.ts`](https://github.com/elastic/kibana/blob/main/x-pack/solutions/security/plugins/security_solution/server/lib/detection_engine/rule_types/ml/ml.ts)),
   when the anomaly holds the field. opentide attaches such lists and does not write their items.
2. Falco's exceptions compare text exactly, and Falco has the field `evt.hostname`
   ([fields](https://falco.org/docs/reference/rules/supported-fields/)). That a Sysdig agent takes it in an exception is
   unverified. The lab trial decides.
3. An exclusion rule in GravityZone acts on every detection rule, and opentide does not manage them.

This follows from the exclusions spec, from what `backtest` supports, and from the vendors' public sources. None of it
was tried on a tenant.

#### When a rule cannot take it

A name in a filter is enough for most rules. These are the cases where it is not:

- the platforms marked "no" or "not yet" above;
- **a rule on `rule::1.x`**, which has no entity map. Only the log's own column can help it, and no language lowers yet.
  So until then `avoid` leaves a machine alone while any enabled 1.x rule sees it. At first this will be the most
  common case, and moving those rules to `rule::2.0` ends it;
- a rule that names no machine in its output, on logs that name none either, or that a column of RFC 0051 does not
  describe yet;
- a log that calls the machine something else, such as a firewall's log that knows only a shared address;
- the vendor's own detections, which opentide does not deploy.

Of 2,607 public Sentinel rules, 589 (23%) map no host, address or account. By the tables they declare, most
of them read posture or product data that a test machine never appears in, or logs such as `Syslog` (228 rules) and
`CommonSecurityLog` (35) that have a host column of their own. So the entity map alone would block far too often, and two rules of this RFC narrow it: the
filter on the log's own column, once queries lower, and this one:

- **Only rules that see the machine count.** A rule is left out of the question when RFC 0051 answers `no`, for the
  machine's `asset` and tenant, about every record that the rule reads. Any other answer counts, and so does a machine
  without an `asset`.

`real_alerts` then decides, for the range or for one machine:

| Value | A machine that some rule sees and cannot leave out |
|-------|----------------------------------------------------|
| `avoid` (default) | It is not attacked. Its procedures go to another machine that fits, or are left out with the reason `real_alerts` |
| `allow` | It is attacked. The rules that may alert are listed before the first command, with the machine, the run's id and its times, so that whoever gets the alert can recognise it |

**Accepting one rule.** Under `avoid`, a rule listed in `real_alerts_from` no longer keeps a machine out. Every other rule still
does, also one that is added later. So one rule that names no machine cannot stop a whole night, and nobody has to accept
all alerts because of it. The list holds rules and not tenants or patterns, and a rule in it is reported like one under `allow`.

**It is never silent.** Before the first command, and in `--dry-run`, `--plan`, the report and the issue, opentide MUST say
which machines are left alone or may alert, the rules that cause it with the reason for each, and the line that would
change it:

```text
1 machine is left alone: a rule there cannot take its exception and could raise a real alert.
  linux-lab-01  sysdig::lab  "Shell in a container"  Sysdig exceptions on host names are not supported yet
  12 procedures are not tested because of this.
  To accept alerts from this rule only, add its UUID to [simulation] in simulation.toml:
    real_alerts_from = ["5d0c7c1e-0b7e-4f0a-9f6e-2a4f8f1f7c11"]
  To accept them from every rule, add to [[machines]] linux-lab-01:  real_alerts = "allow"
```

`validate` says the same in the finding `range_exclusion_unsupported` or `range_exclusion_unreachable`, on the rule, in the
pull request that adds the rule or the machine. The vendor's own detections do not count for `avoid`, because opentide
cannot list them. The output says in one line that they can always alert. Where alerts are not wanted at all, the logs
of the test machines SHOULD go to a test tenant.

**Validation.** `opentide validate` compares the file with what `simulation.toml` gives. `opentide generate
exclusions`, also part of `opentide generate`, writes it, and the editor offers that as a quick fix.

| Code | Level | When |
|------|-------|------|
| `simulation_config` | error | An unknown key, a missing one, an empty `tenants` or `seen_as`, a blank value, or a `key` that is not a secret reference |
| `simulation_host_key` | error | `host_key` is missing or is not a public key |
| `simulation_tenant_unknown` | error | A tenant is not configured |
| `simulation_tenant_not_recorded` | error | A tenant of a machine does not accept `RELEASE` |
| `simulation_placeholder` | error | An unknown `{{…}}`, or a value that section 1 does not allow |
| `range_name_duplicate` | error | Two machines have the same slug |
| `range_exclusion_stale` | error | The generated file is not what `simulation.toml` gives |
| `range_exclusion_unsupported` | advisory | The rule's platform cannot take the entry. The finding names the machines it affects and what `real_alerts` makes of them |
| `range_exclusion_unreachable` | advisory | A rule that sees a test machine names it neither in its output nor in a column of its logs. The same is said |
| `simulation_real_alerts_unused` | advisory | `real_alerts_from` lists a rule that does not exist, or that can take the exclusion of every machine it sees |
| `simulation_command_syntax` | advisory | The command does not parse in the procedure's shell |
| `simulation_no_machine` | advisory | No machine fits a procedure that has a `cleanup` |
| `simulation_reset_missing` | advisory | `cleanup: reset`, and no machine that fits has a `reset` |
| `simulation_reach` | advisory | The rule reaches back too far for its procedures to be kept apart ([section 4](#what-runs-at-the-same-time)) |
| `simulation_policy_unreachable` | advisory | `every` cannot be kept with `budget`. The finding names the record as its source |

`advisory` is the level of RFC 0048 that never fails a pipeline, not even with `--strict`. The errors depend only on
the change itself.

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
protected environment that holds the SSH key and a read-only account of each platform. It never runs on a push.
The cron it writes is `17 4 * * *`, and in GitLab the schedule sets `OPENTIDE_SIMULATION`. It keeps one issue, labelled
`opentide-simulation`, which closes itself when nothing fails.

- A pull request MUST NOT start a simulation, and the key MUST NOT be readable from one. A pull request only
  validates, prints the commands that would run, and replays recorded logs.
- In CI, commands MUST come from the tip of the default branch.
- **On a person's computer** they come from that person's checkout, which may be somebody else's pull request. When
  `simulation.toml` or a procedure that would run differs from the tip of the default branch, opentide MUST print
  each `connect`, `reset` and command that differs, and ask. Until the answer nothing runs, `connect` included.
  Without a terminal it stops with a usage error, and `--yes` does not answer this question.
- A command of `setup` or of a step MUST NOT be sent until the applied-exclusions record shows, for every rule and
  tenant that can take it, the range exclusion of each machine touched, by name and with the digest that applies
  today.
- **Rules that would alert anyway.** While an enabled rule sees the machine and cannot take its exclusion, the machine is
  used only with `real_alerts = "allow"`, or when `real_alerts_from` lists that rule ([section 8](#when-a-rule-cannot-take-it)).
- When a command times out or the connection breaks, opentide MUST end the process it started, and its children,
  before the cleanup. When it cannot confirm that, only a reset pays the debt, also for `cleanup: none`.
- The cleanup MUST be tried after a failure and after a timeout. When it fails, the machines are reset. When
  that fails too, or there is no `reset`, they MUST NOT be used for another unit until a person has released them
  with `opentide simulate release <machine>`, which removes the folder and the lock.
- One run at a time on each machine, held by the lock of [section 4](#4-the-night).
- The report keeps only the first lines of a command's output, and prints text that comes from a machine or
  a log as escaped code.
- **Outside a run.** The job MUST list what the rules match on test machines since its last list, without what falls
  in opentide's own connections, since no alert would show an intruder there. It is a section of the issue and
  `outside` in the JSON, and does not change the exit code. While it holds a rule that the quiet run did not match,
  the issue MUST stay open.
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
0.2026.11.29 proves all of it, 50 items. We then broke the implementations in thirty ways, one at a time, such as
ignoring a missing cleanup or counting a late log, and Verus refused all thirty. The model is in
[specifications#334](https://github.com/opentidehq/specifications/issues/334). It shows that the contracts
can be met, not that shipped code meets them.

#### 10.1 The gate (`gate.rs`)

> **No setup or attack command reaches a machine unless its procedure can be undone, the run is trusted, and no
> machine that it touches owes a cleanup to another unit.**

```rust
pub enum Undo { Command, Reset, Nothing, Missing }   // Missing: no `cleanup`, or none for this machine's surface
pub open spec fn undoable(c: Case) -> bool {
    match c.undo { Undo::Missing => false, Undo::Reset => c.reset_possible, _ => true }
}

/// Each fact holds for every machine that the procedure touches.
pub open spec fn admissible(c: Case) -> bool {
    &&& undoable(c)
    &&& c.trusted_source                 // section 9: the default branch's tip, or what a person has just confirmed
    &&& !c.from_pull_request
    &&& c.host_key_matches
    &&& c.exclusion_deployed             // on every rule and tenant that can take it
    &&& (c.all_can_take || c.alerts_allowed)   // every rule that sees it takes the exclusion, `real_alerts = "allow"`,
                                               // or `real_alerts_from` lists each one that does not
}

pub enum Event {
    Sent { unit, procedure, owes: bool },   // `owes` is false only for `cleanup: none`
    Cut { unit, procedure },                // a command may still be running
    Cleaned { unit, procedure },            // the cleanup command succeeded
    Reset,                                  // the machine was restored, or a person released it
}
pub struct Debt { unit, procedure, reset_only: bool }

/// What a machine still owes: a fold over its whole history. `Sent` adds a debt when it owes. `Cut` adds one
/// with `reset_only`. `Cleaned` removes those of its unit and procedure, except `reset_only`. `Reset` removes all.
pub open spec fn owed(log: Seq<Event>) -> Seq<Debt>;

pub open spec fn clean_for(log: Seq<Event>, unit: u64) -> bool {
    forall|i: int| 0 <= i < owed(log).len() ==> owed(log)[i].unit == unit && !owed(log)[i].reset_only
}
pub open spec fn may_attack(c: Case, logs: Seq<Seq<Event>>, unit: u64) -> bool {      // logs: one for each machine touched
    admissible(c) && forall|m: int| 0 <= m < logs.len() ==> clean_for(logs[m], unit)
}
pub open spec fn may_clean(host_key_matches: bool, log: Seq<Event>, unit: u64, procedure: u64) -> bool {
    host_key_matches && exists|i: int| 0 <= i < owed(log).len()
        && owed(log)[i].unit == unit && owed(log)[i].procedure == procedure
}

fn attack(c: &Case, ms: &Vec<Machine>, unit: u64) -> (r: Option<Attack>)
    requires forall|m: int| 0 <= m < ms.len() ==> ms@[m].wf(),       // its debts are owed(its log)
    ensures  r is Some <==> may_attack(*c, logs_of(ms@), unit);

fn clean(&self, host_key_matches: bool, unit: u64, procedure: u64) -> (r: Option<Cleanup>)
    requires self.wf(),
    ensures  r is Some <==> may_clean(host_key_matches, self.log@, unit, procedure);

fn record(&mut self, e: Event)
    requires old(self).wf(),
    ensures  final(self).wf(), final(self).log@ == old(self).log@.push(e);
```

`unit` is new for every run, so a run that starts again does not mistake an old debt for its own.

The function that writes to the SSH connection takes one of three permits. Their fields are private, so nothing
else can make one:

| Permit | Made by | Covers |
|--------|---------|--------|
| `Attack` | `attack` | `setup` and the steps |
| `Cleanup` | `clean` | The cleanup of a debt. It needs the host key and the debt, and nothing else, so it is never refused because a file or an exclusion changed since the attack |
| `Probe` | a matching host key and a trusted source | Only text built into opentide: sign in, names and addresses, the marker, the folder, the lock, ending a process, asking the shell to check a command. A threat's text is only ever its data: read by the syntax check or written to the folder, and not run |

Two theorems on top, both proved on the model. In every history in which each `Sent` passed the gate, of any length,
every command belongs to a procedure that can be undone, none to a pull request, and none met a machine that
owed something to another unit. And after a `Cut`, no cleanup makes the machine usable again, only a reset.

The debts are the folders that remain on the machine (section 4), so they outlive the run even when the job is
killed. The folder is written, and `Sent` recorded, before the command goes out.

#### 10.2 The range (`range.rs`)

> **The generated exclusions cover every name of every test machine on its tenants, and nothing else.**

```rust
fn exceptions(ms: &Vec<TestMachine>) -> (r: Option<Vec<Entry>>)
    ensures
        r is Some <==> slugs_differ(ms@),
        r matches Some(es) ==> names_differ(es@) && filled(es@)
            && forall|t: Tenant, k: Kind, x: Text|
                excepted(es@, t, k, x) <==> in_range(ms@, t, k, x);

// in_range: some machine has t among its tenants and x, of kind k, in seen_as
// excepted: some entry of kind k has t among its tenants and x among its values
// filled: no entry has an empty list of tenants or of values, which could be read as "all"
```

Left to right, nothing outside `seen_as` is silenced. That `seen_as` names only the test machine is held by
`identify` and by review, not by this proof. Right to left, no test machine is forgotten. `Tenant` is
the pair of platform and tenant, and `Text` compares in lower case. `validate` compares the file with the
output of this function, so "stale" cannot mean anything else.

For the query that CI runs, the range's entries go, and no other entry goes with them. That is one filter over a
list, whose specification would repeat the code, so tests hold it.

#### 10.3 The result (`verdict.rs`)

> **"Caught" is never said for a match that is not proven to come from the attack, nor for a window whose logs are
> known to have come too late. "Missed" is never said when something was not checked.**

```rust
/// Matches of one window that belong to the attack's minutes (section 6).
pub struct Count { by_run_id, by_machine, untied }

pub struct Window {
    complete: bool,        // every page of every answer for this window was read, the one behind `then` too
    now: Count,
    then: Option<Count>,   // over the logs that had arrived; None: the platform has no time of arrival
    alone: bool,           // no other attack that this rule could join with this one lies in the window
}
/// The same windows, without the workspace's other exclusions.
pub struct Bare { complete: bool, found: Count, alone: bool, quiet: Option<bool> }

pub enum Run { Done, Failed, NotSent }          // NotSent: every dataset it needs was silent (section 4)
pub struct Facts { run: Run, logs: Logs, trace_missing: bool, quiet: Option<bool>, windows: Vec<Window>, bare: Bare }

pub open spec fn proven(c: Count, alone: bool, quiet: Option<bool>) -> bool {
    c.by_run_id > 0 || (c.by_machine > 0 && alone && quiet == Some(false))
}
pub open spec fn alerted(w: Window, quiet: Option<bool>) -> bool {
    proven(w.now, w.alone, quiet)
        && (w.then matches Some(c) ==> proven(c, w.alone, quiet))
}

/// The first line that holds is the result. `some(f, p)`: a window of f has the property p.
pub open spec fn result(f: Facts) -> Verdict {
    if f.run == Run::Failed { Verdict::DidNotRun }
    else if f.run == Run::NotSent { Verdict::NoLogs }
    else if some(f, |w: Window| alerted(w, f.quiet)) { Verdict::Caught }
    else if f.logs == Logs::NoneArrived && !any_match(f.bare.found) && !some(f, |w: Window| any_match(w.now)) { Verdict::NoLogs }
    else if f.windows.len() == 0 || some(f, |w: Window| !w.complete) { Verdict::CannotCheck }
    else if some(f, |w: Window| proven(w.now, w.alone, f.quiet)) { Verdict::TooLate }
    else if some(f, |w: Window| w.now.by_machine > 0) { Verdict::NotProven }
    else if some(f, |w: Window| w.now.untied > 0) { Verdict::Unclear }
    else if !f.bare.complete { Verdict::CannotCheck }
    else if proven(f.bare.found, f.bare.alone, f.bare.quiet) { Verdict::Excluded }
    else if f.bare.found.by_machine > 0 { Verdict::NotProven }
    else if f.bare.found.untied > 0 { Verdict::Unclear }
    else if f.logs == Logs::Unknown { Verdict::CannotCheck }
    else if f.trace_missing { Verdict::TraceNotSeen }
    else { Verdict::Missed }
}

fn verdict(f: &Facts) -> (v: Verdict)
    ensures v == result(*f);
```

`quiet` is `None` when nothing can be said, and then a tie by machine proves nothing. `result` settles every
case, so an implementation has no freedom left. It follows, and is proved:

- "Caught" is said exactly when the procedure ran and some window alerted.
- "Missed" is said exactly when it ran, the logs arrived, no trace is missing, there was a window, every answer was
  complete, and nothing matched, with or without the other exclusions.
- Every result that counts as a failure rests on complete answers.
- "Too late" is said only for a proven match whose logs are known to have come after the live rule looked.

"Not covered" and "No commands" are decided before, from the files alone.

**The exit code** has a contract of its own, because a wrong `0` is quiet and costly. `class` puts each result into one
of four classes by the lists of [section 7](#7-results), and `known` marks its two standing reasons:

```rust
/// `owes`: a machine still owes a cleanup when the run ends.
fn outcome(r: &Vec<Said>, overdue: bool, owes: bool) -> (o: Outcome)
    ensures
        o == Outcome::Failed <==> holds(r@, Class::Failure),
        o == Outcome::Passed <==> !holds(r@, Class::Failure) && !holds(r@, Class::Gap) && !overdue && !owes;
```

#### 10.4 The night's plan (`night.rs`)

> **A night keeps to its budget, keeps apart what one rule could join, and names everything it leaves out. What
> ranks first and fits always runs.**

```rust
pub struct Claim { rule, gap: u32, wide: bool }      // `wide`: the rule may join what different machines did
pub struct Place { machines: Vec<MachineId>,         // the main machine and every other one it touches
                   from: u32 }                       // until then a rule still sees an earlier night's attack
pub struct Due   { places: Vec<Place>,               // one for each main machine that fits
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
    &&& forall|s: int| 0 <= s < slots.len() ==> exists_at(d, slots[s]) && ready(d, slots[s]) && end(d, slots[s]) <= budget
    &&& forall|a: int, b: int| 0 <= a < b < slots.len() ==>
            slots[a].due < slots[b].due && apart(d, slots[a], slots[b])
}

fn night(d: &Vec<Due>, budget: u64) -> (r: (Vec<Slot>, Vec<usize>))   // planned, left out
    requires budget <= u32::MAX,                                      // seconds, for attacks alone
    ensures
        sound(d@, r.0@, budget),
        forall|s: int| 0 <= s < r.0.len() ==> earliest(d@, r.0@, s),
        forall|i: int| 0 <= i < d.len() ==> (planned(r.0@, i) <==> !listed(r.1@, i)),
        forall|i: int| 0 <= i < d.len() && listed(r.1@, i) ==> no_room(d@, r.0@, budget, i);

// ready: the slot starts no sooner than its place's `from`
// earliest: with only the units ranked before it in place, none of its places would let the unit start sooner
// no_room: with only units that rank before it in place, there is no place and no start inside the budget
//   at which it would be apart from them
```

The slots are in the policy's order, not in the order of time, and are sorted by `start` before they run. `d` is in the
policy's order. `gap` and `wide` come from the lowered query, `cost` and `from` from the record. `no_room`
keeps the function from leaving everything for tomorrow, and from letting a lower rank push out a higher one.
It follows, and is proved, that the unit which ranks first always runs when it has a place and fits between that place's `from` and the budget.
`parallel` is met by offering at most that many machines.

The same `apart` decides during the night whether a unit may start at the real time.

#### 10.5 What this needs from `opentide-mir`

> **A column is called a copy only when every row holds, in it, the value that each event behind the row has in the
> source column.**

Sections 4 and 8 rest on three facts about a lowered query. RFC 0045 does not have them. Its `lineage` gives everything
that a column's values and rows depend on, the columns of a filter included, and not whether a value is unchanged.
They are therefore requirements on `opentide-mir`, in the terms of [specs/mir.md](../specs/mir.md), to be proved there:

```rust
pub struct Copied { source: Name, column: Name }        // `source` as the node writes it: a name, a list or a pattern

/// Which source columns `column` is a copy of, in the rows of the node at `at`.
pub open spec fn copied_from(m: Module, at: At, column: Name) -> Option<Seq<Copied>>;
/// Whether a filter that reads `columns` over the rows of `main` can stand on those sources instead.
pub open spec fn filter_moves(m: Module, columns: Set<Name>) -> bool;
/// Whether events that are left out can only take alerts away.
pub open spec fn grows(m: Module) -> bool;
```

All three are defined node by node, as `lineage` is. The functions that compute them MUST give what the definitions give, and
the definitions MUST be proved right, for every well-formed `m`, trace `t` and run:

- **`copied_from`.** When it gives a list, then for every admitted `Env`, every row at `at` and every event behind that
  row: some entry's `source` matches the event's source, and the row's value in `column` equals the event's value in the
  `column` of every entry that matches. Missing is a value here. A row with no event behind it claims nothing.
- **`filter_moves`.** Let `p` be a predicate that reads only `columns`, in one row, and cannot stop a run. Let `above` be
  `m` with a `filter` of `p` over `main`, and `below` be `m` with, over each source node that `copied_from` reached, a
  `filter` of `p` with that node's own columns in place of `columns`. All of `columns` MUST reach the same nodes. Then for every admitted `Env` of one there is an admitted `Env` of
  the other with the same rows of `main`, and the same stops. It is a filter at those nodes and not fewer events in the
  trace, because another part of the query may read the same source.

- **`grows`.** Let `below` be `m` with a filter over any of its source nodes. Then for every admitted `Env` of `below` there
  is an admitted `Env` of `m` in which every alert of `below` has an alert of `m`, in the same run, with at least the same
  events behind it. So no alert is raised only because a machine's logs were left out. Its values, such as a count, may
  differ.

| Node | `copied_from` | `filter_moves` |
|------|---------------|----------------|
| `source` | the column itself, unless it is one of the module's own (`$time`) | yes |
| `filter`, `write` | from the input | yes |
| `map` | from the input, when the column is kept, or set by a term that is a plain field | yes |
| `expand`, `hop` | from the input, when the node does not set the column | yes |
| `union` | from every input; nothing when one gives nothing, or when a source would have two different columns | yes |
| `group` | from the input, when the column is a key, its term is a plain field and `list_key` is `whole` | yes, without `max_groups` |
| `ref` | from the plan it names | when nothing else names that plan |
| `keep`, `window`, `session` | from the input, when the node does not set the column | no: the rows left out change the others |
| `scan`, `fill`, `join`, `sequence`, `path`, `apply`, `box`, `alerts`, `reference`, `values`, every aggregate | nothing | no |

- `filter_moves` needs a yes at every node on the way, for every column. So it can hold above a `group` only when each of
  `columns` is one of that group's own keys, because then whole groups go. It does not hold when a term or predicate on the way may fail the run or turn the rule
  off, because an event that is left out can no longer do that.
- To set or drop a column `a` also changes what `a.b` reads. A `keep` list that names `a.b` does not keep the map `a`.
- The last line is stricter than it has to be. A later version MAY give more there, once the theorem is proved for it.

`grows` is a yes only when nothing in the query can be met by less:

- There is no `anti` join, `fill`, `path`, `apply`, box, or plan inside a predicate or term.
- There is no `keep`, `window`, `session`, `scan`, `sequence` or `max_groups`, where a row that goes makes room for
  another. A `sequence` with a `forbid` step also looks for something missing.
- An outer join is refused, because a column of its added side can become missing.
- An aggregate may be tested in one way only: a `count` or `distinct` that is greater than, or at least, a constant, and
  not inside a `not` or a `negated` test. The trigger of the alert is held to the same. No other test, key or join reads
  an aggregate.
- No term or predicate may stop a run.
- The alert has no `dedup`, `cap`, `suppression`, `consumes` or `guardrails`. With any of them, an alert that is gone no
  longer holds back a later one, or no longer uses up its events.

Whatever opentide cannot tell is a no, and the filter then goes after the output. This refuses more than it has to. A later
version MAY accept more, once the theorem is proved for it.

**What was tried.** Both definitions of the table, and "wide" of section 4, were compared with the reference evaluator of
[specifications#347](https://github.com/opentidehq/specifications/pull/347) on 39,511 generated modules with four traces
each. None of these claims was wrong:

- 145,174 that a column is a copy;
- 87,885 that a filter on one column can move, and 98,784 that one on two columns can;
- 2,638 that a rule which puts rows together is not wide: no row held events of two hosts, and each host alone gave the
  rows that it gave beside the others.

Eleven of the conditions were then lifted one at a time, and a wrong claim turned up each time. They are the dotted name
in a `keep` list, two columns of one source, a plan named twice, `max_groups` for the filter and for "wide", `keep`,
`window`, `session`, one pair of `on` for both sides, `missing_key: same`, and a `keep` whose `past` is `fail` or `off`.

`grows` was compared in the same way on modules of its own, with a part of the events filtered out at every source. It said
yes for 8,194 of 29,816, and no row appeared that the whole trace did not give. Accepting an `anti` join, a `left` join, a
"less than" test, a `keep` or `max_groups` gave a wrong yes each time.

This is a test and no proof. It used one environment, in which the engine always picks the first row. It did not cover
terms that stop a run, `hop`, `write`, streaming rules, the alert level, or the nodes of the last line except `join`.

#### What is not proved

The proofs take these as given. They are held by tests, by the lab trial and by the report's own wording:

- that a command is harmless, and that a cleanup which reports success has cleaned up;
- that a marker's arrival means that earlier events have arrived ([section 5](#5-when-the-query-runs));
- that `seen_as` and the rule's entity map name the right things;
- the three facts of section 10.5, until `opentide-mir` proves them. Nothing uses them before that;
- that a platform answers a query as its live rule would, and how each vendor compiles an exclusion;
- SSH, the shells, and time on the test machine, which is only measured;
- that a process which was ended is gone, and that the lock is taken in one step on every system.

### 11. Affected files on acceptance

- `specs/simulation.md`: sections 2 to 9 as normative text, with the JSON report and every code.
- `specs/objects/threat-2.0.md`: section 1, together with RFC 0049. `specs/sharing.md`: what stays home (RFC 0049).
- `specs/exclusions.md`: its next version, the amendment of section 8.
- `specs/mir.md`: `copied_from`, `filter_moves` and `grows` of section 10.5, with their theorems.
- `specs/workspace.md`: the job, the generated file and the record. `specs/configuration.md`: `simulation.toml`.
- `specs/validation.md` and `specs/linting.md`: the codes and their levels.
- `specs/backtest.md`: leaving out the entries of one source. `specs/contracts.md`: a verdict that only `lab` entries narrow.
- `schemas/`: `simulation.config.1.0`, `simulation.state.1.0`, `exclusions.state.1.1` and `exclusions.policy.1.1`.
- `fixtures/`: machines files with the exclusions they give, and facts with the result they give.

The proposed order: a lab trial with one Windows and one Linux machine, then the machines file with validation and
`--dry-run`, the generated exclusions, the four modules of section 10 with their proofs, the runner, the query check, and
last the policy and `--record`. The exclusions come before the runner, because without them the first run raises real
alerts. Exclusions 1.0 is not in a release yet, and is needed before the first run.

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

## Decided

- **`real_alerts`** (24 December 2026). Whether a machine may be attacked while some rule cannot take its exclusion is the
  user's setting. It has a default, `avoid`, and what it does is always shown.
- **`real_alerts_from`** (24 December 2026). In [a first trial](https://github.com/opentidehq/opentide/pull/4765), one rule that maps no host kept every machine
  out under `avoid`. A single rule can therefore be accepted. This follows from the decision above, and is open to review with the draft.

## Unresolved questions

1. **The defaults of the policy.** `every = "7d"` and `budget = "3h"`. Position: keep them. In the example of
   section 4 the smallest lab then just tests everything within a week, and the job fits GitHub's runners.
2. **The record.** Whether the nightly job may commit its record, or must open a pull request as RFC 0047
   lets a team choose. Position: commit. The record holds no judgement that needs a review.
3. **Windows and cloud logs.** What they call a machine, how late they arrive, and whether markers keep their
   order there. Position: the lab trial decides, and section 5 changes with it. [A first trial](https://github.com/opentidehq/opentide/pull/4765)
   covers Linux and Elastic only: its results agreed with the alerts that the same rules raised.
4. **Kinds in `seen_as`.** Whether telling a host from an account by its form is enough. Position: yes, with
   an explicit table by kind if the trial finds a name that is read wrongly.
5. **The limits** `2m` and `30m`. Position: first guesses, to be set after the trial.
6. **Exceptions by exact spelling, and on machine learning rules.** Whether a Sysdig agent takes a host name in an
   exception, whether Datadog's `host` tag can be compared, and whether opentide should write Elastic's exception items.
   Position: the lab trial answers the first two. The third waits until somebody needs it.
7. **The parsers.** Both are young, at version 0.2, and were read but not compiled. `pwsh-parser` asks for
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
