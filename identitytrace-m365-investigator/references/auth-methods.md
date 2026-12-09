# Unauthorized MFA or passkey enrollment

**Question.** Was a new or modified authentication method authorized, and is it still available for continued access?

1. Obtain Entra audit records for registration, update, and deletion of security info, authentication methods and any Temporary Access Pass changes. Capture initiator, target, result, method family when recorded, and event time. Collect the current method inventory separately and note capture time.
2. Normalize the method family as recorded. A generic FIDO2/passkey label does not establish which physical device or person controlled it. Do not request private keys, passkey material, verification codes, or complete recovery contact values.
3. Correlate with known sign-in sessions, earlier reset or recovery activity, trusted enrollment records, and the user's report. Compare with scheduled enrollment, supported device replacement, and approved self-service or help-desk actions.
4. Separate phone/social-engineering targeting, completed registration, subsequent method use, and resource access. If the method inventory has changed since the event, use audit history to reconstruct the sequence. A clean current snapshot alone cannot establish past state.
5. Recommend a responder compare against the authorized device or factor list and verify removals and sign-in behavior after the action. Where the evidence supports it, identify enrollment policy or help-desk controls relevant to recurrence.

[Microsoft Entra audit activities](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) · [Graph authentication method inventory](https://learn.microsoft.com/en-us/graph/api/authentication-list-methods?view=graph-rest-1.0)
