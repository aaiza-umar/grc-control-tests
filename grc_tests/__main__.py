"""Run all control checks and write evidence files plus a short report.

    python -m grc_tests --evidence-dir samples --out out
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .checks import gcp_no_primitive_roles, leavers_access_removed, workspace_2sv_enforced
from .core import write_evidence


def build_report(results) -> str:
    lines = [
        "# Control test report",
        "",
        "| Control | Test | SOC 2 | ISO 27001:2022 | Checked | Result |",
        "|---|---|---|---|---|---|",
    ]
    for r in results:
        status = "PASS" if r.passed else f"FAIL ({len(r.findings)})"
        lines.append(
            f"| {r.control_id} | {r.title} | {', '.join(r.soc2)} | {', '.join(r.iso27001)} | {r.checked} | {status} |"
        )
    for r in results:
        if r.findings:
            lines += ["", f"## {r.control_id} findings", ""]
            lines += [f"- `{f.subject}`: {f.detail}" for f in r.findings]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run GRC control tests against exported evidence.")
    ap.add_argument("--evidence-dir", type=Path, default=Path("samples"))
    ap.add_argument("--out", type=Path, default=Path("out"))
    ap.add_argument("--break-glass", default="", help="Comma-separated emails allowed to hold Owner")
    args = ap.parse_args(argv)

    e = args.evidence_dir
    bg = {x.strip() for x in args.break_glass.split(",") if x.strip()}
    results = [
        gcp_no_primitive_roles(e / "gcp_iam_policy.json", bg),
        workspace_2sv_enforced(e / "workspace_users.json"),
        leavers_access_removed(e / "hr_leavers.csv", e / "github_org_members.json", e / "workspace_users.json"),
    ]
    for r in results:
        write_evidence(r, args.out)
    report = build_report(results)
    (args.out / "report.md").write_text(report, encoding="utf-8")
    print(report)
    return 0 if all(r.passed for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
