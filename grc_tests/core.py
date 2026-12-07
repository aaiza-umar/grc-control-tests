"""Shared types for control tests: results, findings and evidence files."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path


@dataclass
class Finding:
    subject: str
    detail: str


@dataclass
class Result:
    control_id: str
    title: str
    soc2: list[str]
    iso27001: list[str]
    source: str
    passed: bool
    checked: int
    findings: list[Finding] = field(default_factory=list)
    run_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    source_sha256: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def load_json(path: Path) -> object:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def sha256_of(*paths: Path) -> str:
    """Hash the raw evidence so a reviewer can tell it wasn't changed after the run."""
    h = hashlib.sha256()
    for p in paths:
        h.update(Path(p).read_bytes())
    return h.hexdigest()


def write_evidence(result: Result, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{result.control_id}.json"
    path.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    return path
