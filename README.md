# TUMBSS Center

**T**okens, **U**pkeep, **M**emory, **B**ackup, **S**erver and **S**ecurity: one control center for the work around AI coding agents. It works with Claude Code hooks, runs on plain Python and needs no other packages.

**30%+ fewer tokens per agent call** across our efficiency work since September 2026, which includes this system. [How we measured it](#what-we-measured).

This repo has 22 checks and 20 scheduled jobs. It is a clean version of a private system that runs every day, written fresh for sharing, with a placeholder for every personal setting. We left out the parts tied to our own servers and accounts.

## What it does

| Area | Checks while the agent works | Jobs on a clock |
|---|---|---|
| **Tokens** | Large file reads, long sessions | Context per call, week by week |
| **Upkeep** | Linting, commit messages, retired names, "done" claims with nothing run, changed live build, stopped scheduler | Unused files, reviews that ask first, crashing checks, cost of its own hooks, log size |
| **Memory** | Memory file size, earlier notes on the same topic | Memory file size, notes index, stale notes |
| **Backup** | Unsaved and unpushed work | Newest backup, unpushed repos |
| **Server** | Unsafe server syncs, heavy work on the wrong machine | Site up, DNS, certificate, disk space, failed services |
| **Security** | Destructive commands, secret files, untrusted repos, keys in commits, careful mode, edit freeze | Secrets sweep, key age, package audit |

Every event and job writes one line to an audit log, with secrets removed first.

## How it works

```
agent event -> hook -> matching checks -> allow, add a note, or block -> audit log
clock       -> tick -> jobs that are due -> new problems only          -> audit log
```

- **Rules live in one place.** `config.toml` lists every limit, check and job, and your own file changes only what you need. Nothing runs that isn't listed there.
- **Edits don't go live by themselves.** Hooks run a promoted copy. `promote` runs the tests and changes the live copy only if they pass.
- **A broken check can't lock you out.** If one crashes, the agent carries on and the error is logged.
- **Paid work waits for a person.** A job marked `ask` never starts by itself.

## What we measured

**Median context per model call fell from 247,000 tokens (20 to 27 September 2026) to 165,000 (14 to 28 December 2026), a drop of 33%.** We read it from our own session logs.

This covers all our efficiency work in that time: TUMBSS Center, compacting long sessions earlier, and shorter instructions. We did not measure each part alone, and your result will depend on your work. The `token_meter` job tracks the same number for you.

## Set it up

You need Python 3.11 or newer on macOS or Linux, plus `pytest` to promote a build.

1. Copy this folder into your project and open a terminal inside it.
2. Create `config.local.toml` next to `config.toml` and put your own values there. Git ignores it, and it needs only what you change:

   ```toml
   [safety]
   trusted_owners = ["your-github-name"]

   [[job]]
   id = "site_up"
   url = "https://example.com"
   ```

   Anything still holding a `<YOUR_...>` placeholder is skipped and shown as "not configured".
3. Point it at your project and make the first live build:

   ```sh
   export CLAUDE_PROJECT_DIR=/path/to/your/project
   python3 -m tumbss promote
   ```

4. Merge `examples/settings.json` into your project's `.claude/settings.json`.
5. Run the jobs every hour with cron or any scheduler:

   ```sh
   python3 "$CLAUDE_PROJECT_DIR/.tumbss/live/launch.py" tick
   ```

`tick` prints new problems, so send its output wherever you read messages. `status` shows the last result of every job.

Three files in `.tumbss/` act as switches:

- `DISABLED` turns off everything except the safety gates.
- `CAREFUL` blocks every delete outside the throwaway folders you list.
- `FREEZE` holds one folder name, and edits outside that folder are blocked.

## Before you publish a copy

```sh
python3 scripts/leakscan.py --private-terms ../private-terms.txt
```

The scan looks for keys, tokens, passwords, emails, home folder paths, IP addresses, web addresses and filled-in placeholders, in the files and in git history. The private terms file holds your own names, one per line, and must stay outside the repo. If it's missing, the scan fails.

## What it can't do

- The gates match known patterns. They stop accidents, not someone determined to get around them, so keep permissions tight as well.
- A check that crashes allows the action. We chose that over locking the agent out.
- The leak scan finds known shapes and the words you list. Read the files yourself too.
- The token meter reads local Claude Code session logs, and their format can change.

## Tests

```sh
python3 -m pytest -q
```

GitHub runs the tests, the linter and the leak scan on every push and pull request. Your private terms are not on GitHub, so run that part of the scan yourself before you push.

## Licence

This project uses the [MIT licence](LICENSE), so you can use and change it freely if you keep the copyright notice.
