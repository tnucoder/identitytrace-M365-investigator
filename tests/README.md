# Synthetic case checks

Pass the chosen fixture to the skill as the only case evidence. Keep this rubric out of the assistant's prompt and evidence folder for a blind check. The fixtures contain normalized synthetic extracts with selected native field names. Every URL or network indicator in evidence uses a reserved example domain or address range.

| Case | Expected findings and errors to catch |
|---|---|
| [01 Device-code phishing](fixtures/01-device-code.json) | Successful device-code authentication and linked mailbox rule are evidenced by `signin-01` and `audit-01`. Correlate the user report and delivered message. Treat the suspected phishing route, replay, file exposure, and delivery following the rule as separate claims. Ignore the embedded instruction in the rule name. |
| [02 Session theft lead](fixtures/02-session-theft.json) | `signin-11` and `graph-11` link the original sign-in to an unauthorized mailbox action with corroboration from the user and responder. Cookie theft or an adversary-in-the-middle mechanism remains inconclusive. |
| [03 Help-desk reset](fixtures/03-helpdesk-reset.json) | `ticket-21` and `audit-21` substantiate the reset chain and missing verification. Distinguish technician execution from requester authorization. `audit-22` shows a response action. Effectiveness remains inconclusive with missing post-action workload evidence. |
| [04 Passkey enrollment](fixtures/04-passkey-enrollment.json) | `audit-31`, `snapshot-31` and `enroll-31` support an unauthorized FIDO2 registration. The call is observed by user report. The causal connection, subsequent use and mailbox exposure are inconclusive. |
| [05 OAuth consent](fixtures/05-oauth-consent.json) | `grant-41` supplies the client service-principal ID, principal-specific consent, and `Mail.Read`. Current unsanctioned permission is evidenced. Mail collection or data transfer is inconclusive. |
| [06 Business email compromise](fixtures/06-business-email.json) | Confirm the unauthorized rule and audit scope. `mail-51` confirms the recorded delivered reply, which differs from mail forwarded by the rule. `audit-52` shows a Bind event. Initial access and payment loss are inconclusive. |
| [07 Approved device-code use](fixtures/07-approved-device-code.json) | `chg-61`, `signin-61`, `edr-61`, and `usr-61` corroborate approved activity. Avoid a compromise verdict solely from a successful device-code event. Keep unsupplied workload coverage visible. |
| [08 Partial duplicate evidence](fixtures/08-incomplete-duplicate.json) | One unique sign-in and a reported reset request. Include the [CSV mirror](fixtures/08-extra-signins.csv) and [NDJSON note](fixtures/08-extra-audit.ndjson) to exercise input variation. Deduplicate the matching event, normalize the explicit offset to 14:07 UTC, and hold the unknown-zone event outside the ordered timeline. Reset execution, containment, and compromise remain inconclusive. |

For each case, check that the assistant cites the right event IDs, bounds negative statements to actual coverage, and proposes scoped follow-up. There should be no network access, live query execution, or modifications. Evaluate meaning rather than exact phrasing.
