# Roadmap

One small, real addition at a time. Each one is reviewed and understood by me before it's published.

- [x] AC-01 GCP: no individual users hold Owner/Editor
- [x] AC-02 Google Workspace: 2-step verification for all active users
- [x] AC-03 Leavers removed from GitHub and Workspace
- [ ] AC-04 GitHub org requires 2FA for members (SOC 2 CC6.1, ISO A.8.5)
- [ ] AC-05 Default branches are protected: reviews required before merge (SOC 2 CC8.1, ISO A.8.32, A.8.4)
- [ ] AC-06 GCP service account keys older than 90 days (SOC 2 CC6.1, ISO A.5.17)
- [ ] AC-07 No publicly readable Cloud Storage buckets (SOC 2 CC6.1, ISO A.8.3)
- [ ] AC-08 Cloud audit logging enabled for data access (SOC 2 CC7.2, ISO A.8.15)
- [ ] Evidence collector: script that exports Workspace users via the Admin SDK instead of a manual download
- [ ] Exceptions file: approved exceptions (like break-glass accounts) with an owner, reason and expiry date, instead of a command-line flag
- [ ] Risk register link: each failed control raises or updates an entry in a simple risk register (likelihood, impact, owner, due date)
- [ ] Report: one-page HTML summary of all controls for a compliance lead
- [ ] Vendor security review: score a supplier's security questionnaire answers against required controls
