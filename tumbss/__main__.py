"""Command line: hook | tick | run <job> | status | promote."""

from __future__ import annotations

import argparse
import sys

from tumbss import engine, promote, schedule
from tumbss.core import Context, load_context, read_state, unset


def hook() -> int:
    try:
        code, out, err = engine.handle(sys.stdin.read(), load_context())
    except Exception as exc:  # a broken setup must not lock the agent out
        print(f"tumbss error: {type(exc).__name__}", file=sys.stderr)
        return 0
    sys.stdout.write(out)
    sys.stderr.write(err)
    return code


def status(ctx: Context) -> list[str]:
    done = read_state(ctx)["jobs"]
    lines = [f"{len(ctx.config['check'])} checks, {len(ctx.config['job'])} jobs"]
    for job in ctx.config["job"]:
        last = done.get(job["id"])
        text = ("not configured" if unset(job) else "never run" if not last
                else last["problem"] or last["detail"])
        lines.append(f"  {job['id']}: {text}")
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(prog="tumbss", description=__doc__)
    sub = parser.add_subparsers(dest="name", required=True)
    for name in ("hook", "tick", "status", "promote"):
        sub.add_parser(name)
    sub.add_parser("run").add_argument("job")
    args = parser.parse_args()
    if args.name == "hook":
        return hook()
    ctx = load_context()
    if args.name == "promote":
        ok, text = promote.promote(ctx)
        print(text)
        return 0 if ok else 1
    lines = {"tick": lambda: schedule.tick(ctx), "status": lambda: status(ctx),
             "run": lambda: schedule.run_now(ctx, args.job)}[args.name]()
    print("\n".join(lines) or "Nothing to report.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
