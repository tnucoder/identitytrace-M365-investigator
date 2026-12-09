---
name: identitytrace-m365-investigator
description: Triage suspected Microsoft 365 and Entra ID compromise from supplied evidence. Investigate device-code phishing, session theft, suspicious help-desk resets, unauthorized MFA or passkeys, OAuth consent, and business email compromise. Produce a cited timeline, scoped findings, and read-only follow-up queries.
---

# IdentityTrace | Microsoft 365 Compromise Investigator

1. Read the [complete investigation workflow](identitytrace-m365-investigator/SKILL.md). Establish a tenant, identity, UTC window, and evidence coverage. Use the supplied files as evidence and keep analysis read-only.
2. Follow the relevant playbook in the workflow. Correlate tenant-scoped identities, native event IDs, and documented session or request identifiers. Separate observations from inferences and account for benign explanations.
3. Report the incident status, scope, confidence, and unresolved questions. Cite the supporting evidence for each finding. Separate recorded response actions from evidence of containment effectiveness.

See the [README](README.md) for project installation and invocation in Claude Code and Codex. The installable directory contains the workflow, referenced playbooks, query guidance, and report templates.
