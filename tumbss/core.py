"""Config, events, results, redaction, audit and state. No third-party packages."""

from __future__ import annotations

import json
import os
import re
import ssl
import tomllib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PLACEHOLDER = re.compile(r"<YOUR_[A-Z_]+>")
PACKAGE_ROOT = Path(__file__).resolve().parent.parent
SYSTEM_CERTIFICATES = "/etc/ssl/cert.pem"
LOCAL_CONFIG = "config.local.toml"  # your own settings; git ignores this file


@dataclass(frozen=True)
class Context:
    root: Path  # the project the agent works in
    config: dict[str, Any]

    @property
    def state_dir(self) -> Path:
        return self.root / self.config["paths"]["state_dir"]


@dataclass(frozen=True)
class Event:
    name: str
    tool: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def input(self) -> dict[str, Any]:
        value = self.raw.get("tool_input")
        return value if isinstance(value, dict) else {}


@dataclass(frozen=True)
class Result:
    status: str = "ok"  # ok | note | block | skip | error
    text: str = ""


OK = Result()


def merge(base: dict[str, Any], own: dict[str, Any]) -> dict[str, Any]:
    """Your settings over the shipped ones. Checks and jobs are matched by id, or added."""
    out = dict(base)
    for key, value in own.items():
        if key in ("check", "job"):
            rows = {row["id"]: row for row in base.get(key, [])}
            for row in value:
                rows[row["id"]] = {**rows.get(row["id"], {}), **row}
            out[key] = list(rows.values())
        else:
            out[key] = {**base.get(key, {}), **value}
    return out


def load_context(root: Path | None = None, source: Path = PACKAGE_ROOT, own: bool = True) -> Context:
    root = root or Path(os.environ.get("CLAUDE_PROJECT_DIR") or Path.cwd())
    config = tomllib.loads((source / "config.toml").read_text(encoding="utf-8"))
    if own and (source / LOCAL_CONFIG).exists():
        config = merge(config, tomllib.loads((source / LOCAL_CONFIG).read_text(encoding="utf-8")))
    return Context(root.resolve(), config)


def parse_event(text: str) -> Event:
    raw = json.loads(text)
    if not isinstance(raw, dict) or not raw.get("hook_event_name"):
        raise ValueError("no hook_event_name")
    return Event(str(raw["hook_event_name"]), str(raw.get("tool_name") or ""), raw)


def tls_context() -> ssl.SSLContext:
    """Normal certificate checks. Some Python installs ship without a list of trusted
    certificates and would call every site broken, so those use the system's list."""
    context = ssl.create_default_context()
    paths = ssl.get_default_verify_paths()
    if not paths.cafile and not paths.capath and Path(SYSTEM_CERTIFICATES).exists():
        context.load_verify_locations(SYSTEM_CERTIFICATES)
    return context


def unset(value: Any) -> bool:
    """True when a setting, or anything inside it, is still a placeholder."""
    if isinstance(value, dict):
        return any(unset(v) for v in value.values())
    if isinstance(value, list):
        return any(unset(v) for v in value)
    return isinstance(value, str) and bool(PLACEHOLDER.search(value))


def redact(value: Any, rules: dict[str, Any]) -> Any:
    """Remove secrets from every string. A value under a secret-looking key goes whole."""
    if isinstance(value, dict):
        return {k: rules["marker"] if re.search(rules["key_names"], str(k)) else redact(v, rules)
                for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, rules) for v in value]
    if isinstance(value, str):
        for pattern in rules["patterns"]:
            value = re.sub(pattern, rules["marker"], value)
    return value


def audit(ctx: Context, row: dict[str, Any]) -> None:
    """One redacted line per event or job, pass or fail."""
    ctx.state_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    line = json.dumps(redact({"at": now.isoformat(timespec="seconds"), **row},
                             ctx.config["redact"]))
    with (ctx.state_dir / f"audit-{now:%Y-%m}.jsonl").open("a", encoding="utf-8") as out:
        out.write(line + "\n")


def read_state(ctx: Context) -> dict[str, Any]:
    try:
        return json.loads((ctx.state_dir / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"jobs": {}, "sent": {}}


def write_state(ctx: Context, state: dict[str, Any]) -> None:
    ctx.state_dir.mkdir(parents=True, exist_ok=True)
    tmp = ctx.state_dir / "state.json.tmp"
    tmp.write_text(json.dumps(state, indent=1), encoding="utf-8")
    os.replace(tmp, ctx.state_dir / "state.json")
