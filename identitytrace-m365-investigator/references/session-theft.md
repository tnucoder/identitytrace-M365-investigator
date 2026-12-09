# Suspected session theft or adversary-in-the-middle phishing

**Question.** Do the records support unauthorized session use, and can the acquisition mechanism be established?

1. Obtain the user-reported route to sign-in and original security alert metadata. Request approved endpoint, browser, and email telemetry when needed. Work with indicators already collected by those systems.
2. Compare authentication steps, MFA claim details, device and client properties, Conditional Access, interactive/noninteractive records, and resource. Verify that an apparent change is not artifact of token refresh aggregation, source IP attribution, or proxy/NAT behavior.
3. Trace the session or token identifier into available workload records. Identify actions the user or service owner can confirm or disavow. Distinguish a session linkage from evidence of token replay. New device or location, impossible travel, or an MFA claim alone is insufficient.
4. If unauthorized activity is evidenced but acquisition remains unknown, record the activity as confirmed or highly likely as supported and keep adversary-in-the-middle, endpoint theft, and another initial access mechanism as separate hypotheses.
5. If an authorized responder revoked sessions, review after-action identity and workload telemetry. Report successful linked activity after the recorded action, the workload involved, and limitations of the observed window.

[Microsoft Entra identifiers](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-track-linkable-identifiers) · [Noninteractive sign-in limitations](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-noninteractive-sign-ins)
