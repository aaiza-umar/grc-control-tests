# grc-control-tests

Small, readable control tests that check access controls using evidence pulled straight from source systems, instead of screenshots.

Each test reads an export from the system itself, checks one control, and writes an evidence file an auditor can follow: what was tested, against which SOC 2 and ISO 27001 controls, what was found, when it ran, and a hash of the raw evidence so it's clear nothing was edited afterwards.

## Controls covered

| ID | Test | SOC 2 | ISO 27001:2022 | Evidence source |
|---|---|---|---|---|
| AC-01 | No individual users hold GCP Owner/Editor (break-glass accounts allowed by name) | CC6.1, CC6.3 | A.5.15, A.8.2 | `gcloud projects get-iam-policy` |
| AC-02 | All active Google Workspace users are enrolled in 2-step verification | CC6.1 | A.5.17, A.8.5 | Admin SDK `users.list` |
| AC-03 | Leavers no longer have GitHub org or active Workspace access | CC6.2, CC6.3 | A.5.18 | HR leavers export, `gh api orgs/ORG/members`, Admin SDK `users.list` |

## Run it

Needs Python 3.10+ and nothing else.

```bash
python -m grc_tests --evidence-dir samples --out out --break-glass breakglass@example.com
```

This writes `out/AC-01.json`, `out/AC-02.json`, `out/AC-03.json` and `out/report.md`. The exit code is non-zero if any control fails, so it can gate a pipeline.

The `samples/` folder is fictional data with a few problems planted on purpose, so you can see what a failing control looks like.

## Using real evidence

```bash
mkdir evidence
gcloud projects get-iam-policy YOUR_PROJECT --format=json > evidence/gcp_iam_policy.json
gh api orgs/YOUR_ORG/members --paginate > evidence/github_org_members.json
# Workspace users: Admin SDK Directory API users.list, fields primaryEmail, suspended, isEnrolledIn2Sv
# HR leavers: CSV with email, github_username, leave_date
python -m grc_tests --evidence-dir evidence --out out
```

`evidence/` and `out/` are git-ignored so real data never gets committed.

## Continuous testing

`.github/workflows/control-tests.yml` runs the unit tests and the control tests on every push and weekly, and uploads the evidence files as a build artifact. In a real setup the same job would pull fresh exports first, so controls are tested on a rolling basis rather than once before an audit.

## Why I built this

I spent three years as a security engineer in a regulated fintech, supporting external audits and automating access controls such as leaver off-boarding. The audit side was usually the slowest part: chasing screenshots and spreadsheets. This project is a small version of how I'd rather do it, with tests that prove what each control requires and evidence that comes from the system itself.

Built with the help of AI coding tools (Claude), with the control logic, mappings and test cases reviewed by me.

## Tests

```bash
pip install pytest
pytest -q
```
