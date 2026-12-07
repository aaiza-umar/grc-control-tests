import json
from pathlib import Path

from grc_tests.checks import gcp_no_primitive_roles, leavers_access_removed, workspace_2sv_enforced
from grc_tests.core import write_evidence

S = Path(__file__).resolve().parent.parent / "samples"


def test_primitive_roles_flags_user_but_not_break_glass_or_service_accounts():
    r = gcp_no_primitive_roles(S / "gcp_iam_policy.json", {"breakglass@example.com"})
    assert not r.passed
    assert [f.subject for f in r.findings] == ["user:sam.dev@example.com"]


def test_primitive_roles_passes_when_clean(tmp_path):
    p = tmp_path / "policy.json"
    p.write_text(json.dumps({"bindings": [{"role": "roles/viewer", "members": ["user:a@example.com"]}]}))
    assert gcp_no_primitive_roles(p).passed


def test_2sv_ignores_suspended_users():
    r = workspace_2sv_enforced(S / "workspace_users.json")
    assert [f.subject for f in r.findings] == ["priya.ops@example.com"]
    assert r.checked == 4


def test_leavers_flags_github_and_workspace_access():
    r = leavers_access_removed(S / "hr_leavers.csv", S / "github_org_members.json", S / "workspace_users.json")
    details = [f.detail for f in r.findings]
    assert len(r.findings) == 2
    assert any("GitHub" in d for d in details)
    assert any("Workspace" in d for d in details)


def test_evidence_file_has_mapping_and_hash(tmp_path):
    r = workspace_2sv_enforced(S / "workspace_users.json")
    data = json.loads(write_evidence(r, tmp_path).read_text())
    assert data["soc2"] == ["CC6.1"]
    assert len(data["source_sha256"]) == 64
