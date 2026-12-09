# Containment and verification

Record the responder, action, target, approver if known, requested time, event time, source record, outcome, and verification window. Keep credentials, recovery factors, and token values out of the report. During active impact, flag containment for the responder immediately and record which evidence should be preserved when feasible.

| Area | Recommend to an authorized responder | Verify using supplied evidence |
|---|---|---|
| Identity and sessions | Consider blocking sign-in, revoking sessions, rotating compromised credentials, and restoring trusted MFA based on case impact. | Attribute action to an authorized actor, confirm the correct identity, and review post-action sign-ins and workload events. Record cutoff, time observed, and any successful access. Access token behavior depends on workload, expiry, and revocation support. |
| Authentication methods | Have the responder validate known-good factors and remove unauthorized registrations. Use an approved identity-verification and recovery path. | Compare pre/post method inventory with audit changes. Check for new registrations or changes after containment. |
| OAuth and service principals | Review revocation of unauthorized delegated grants, app-role assignments, and app credentials. Check related affected principals. | Inspect each affected grant or assignment by object ID and check subsequent app/workload activity. Password resets do not remove OAuth grants. |
| Mailbox | Preserve audit evidence and have the responder review unauthorized rules, forwarding, delegation, and outbound conversations. | Compare configuration snapshots and audit events, then check for re-creation or continuing suspicious actions. |
| Data and fraud | Identify affected resources and transactions. Route confirmed or suspected harm to the appropriate incident, fraud, and privacy owners. | Confirm handoff and agency independently. Keep fact-based assessment of access, downloads, sharing, and downstream transfer. |

Use **recommended**, **reported**, **execution evidenced**, or **effectiveness verified in scope** per action. Use **effectiveness inconclusive** when post-action coverage is absent or too short. Explicitly report persistent access if observed after the effective action time. A clean sign-in window covers authentication telemetry only. Check relevant workload and configuration evidence before claiming broader effectiveness.

Source: [Microsoft Entra emergency access revocation guidance](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access).
