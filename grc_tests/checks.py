"""Control checks.

Each check reads evidence exported straight from the source system (not screenshots),
tests one control and returns a Result with any findings.
"""

from __future__ import annotations

import csv
from pathlib import Path

from .core import Finding, Result, load_json, sha256_of

# Basic roles that grant broad access across a whole GCP project.
PRIMITIVE_ROLES = {"roles/owner", "roles/editor"}


def gcp_no_primitive_roles(policy_path: Path, break_glass: set[str] | None = None) -> Result:
    """AC-01: no person holds Owner or Editor on a GCP project, except named break-glass accounts.

    Evidence: `gcloud projects get-iam-policy PROJECT_ID --format=json`
    """
    break_glass = break_glass or set()
    policy = load_json(policy_path)
    findings: list[Finding] = []
    checked = 0
    for binding in policy.get("bindings", []):
        for member in binding.get("members", []):
            checked += 1
            if binding["role"] in PRIMITIVE_ROLES and member.startswith("user:"):
                if member.removeprefix("user:") not in break_glass:
                    findings.append(Finding(member, f"holds {binding['role']}"))
    return Result(
        control_id="AC-01",
        title="No individual users hold GCP primitive roles (Owner/Editor)",
        soc2=["CC6.1", "CC6.3"],
        iso27001=["A.5.15", "A.8.2"],
        source=str(policy_path),
        passed=not findings,
        checked=checked,
        findings=findings,
        source_sha256=sha256_of(policy_path),
    )


def workspace_2sv_enforced(users_path: Path) -> Result:
    """AC-02: every active Google Workspace user is enrolled in 2-step verification.

    Evidence: Admin SDK Directory API users.list (fields: primaryEmail, suspended, isEnrolledIn2Sv)
    """
    data = load_json(users_path)
    findings: list[Finding] = []
    active = [u for u in data.get("users", []) if not u.get("suspended", False)]
    for u in active:
        if not u.get("isEnrolledIn2Sv", False):
            findings.append(Finding(u["primaryEmail"], "not enrolled in 2-step verification"))
    return Result(
        control_id="AC-02",
        title="All active Workspace users are enrolled in 2-step verification",
        soc2=["CC6.1"],
        iso27001=["A.5.17", "A.8.5"],
        source=str(users_path),
        passed=not findings,
        checked=len(active),
        findings=findings,
        source_sha256=sha256_of(users_path),
    )


def leavers_access_removed(leavers_csv: Path, github_members_path: Path, users_path: Path) -> Result:
    """AC-03: people who have left no longer have GitHub org or active Workspace access.

    Evidence:
      - HR leavers export (CSV: email, github_username, leave_date)
      - `gh api orgs/ORG/members --paginate` (GitHub org members)
      - Admin SDK users.list (Workspace users)
    """
    with open(leavers_csv, newline="", encoding="utf-8") as f:
        leavers = list(csv.DictReader(f))
    gh_members = {m["login"].lower() for m in load_json(github_members_path)}
    active_ws = {
        u["primaryEmail"].lower()
        for u in load_json(users_path).get("users", [])
        if not u.get("suspended", False)
    }
    findings: list[Finding] = []
    for p in leavers:
        email = p["email"].lower()
        gh = (p.get("github_username") or "").lower()
        if gh and gh in gh_members:
            findings.append(Finding(email, f"still a GitHub org member as '{gh}' (left {p['leave_date']})"))
        if email in active_ws:
            findings.append(Finding(email, f"Workspace account still active (left {p['leave_date']})"))
    return Result(
        control_id="AC-03",
        title="Leavers' access is removed from GitHub and Google Workspace",
        soc2=["CC6.2", "CC6.3"],
        iso27001=["A.5.18"],
        source=f"{leavers_csv}, {github_members_path}, {users_path}",
        passed=not findings,
        checked=len(leavers),
        findings=findings,
        source_sha256=sha256_of(leavers_csv, github_members_path, users_path),
    )
