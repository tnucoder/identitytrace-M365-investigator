# Evidence correlation and confidence

## Coverage ledger

For each source, capture its name, tenant, export time, coverage start and end in UTC, evidence filters, identity scope, completeness, and any limits on retention, ingestion, fields, roles, or licensing. Record one coverage state: **complete for query**, **partial**, **unavailable**, or **unknown**. A complete query can still have incomplete source coverage. Zero rows support a negative finding only when the required source, operation, identity, time window, and query completeness are established. A zero without coverage is inconclusive.

Prefer original Entra interactive and noninteractive exports, Entra directory audit, Purview Unified Audit Log (UAL), and relevant help-desk records. Add current tenant snapshots if investigating continuing access. Defender, email security, endpoint, and SIEM exports can corroborate observations. The same original event in a portal and a SIEM is a single observation.

## Normalize and retain provenance

| Item | Rule |
|---|---|
| Time | Prefer source event time such as `CreatedDateTime`, `ActivityDateTime`, Purview `CreationTime`, or Defender `Timestamp`. Retain the original string and zone, then normalize to UTC. Flag missing or ambiguous zones and distinguish ingestion/export time. Never assume local time. |
| Citation | Use `[source:record-id]`; otherwise use `[filename:CSV row N]` (1-based logical data row), `[filename:line N]` for NDJSON, or `[filename:/value/0]` for JSON. Retain the pointer to nested records. |
| Normalization | Keep event ID, tenant, actor, target, action, result, and source. Preserve original values, including missing values. Retain app/client ID, service principal object ID, resource ID, session ID, correlation ID, UTI, operation, and device evidence when present. |
| Deduplication | Collapse matching copies only when source, tenant, native event ID, and event semantics match. Retain all pointers. Treat conflicting duplicates as a discrepancy. Grouped noninteractive events may represent multiple occurrences. Preserve counts and expand if possible. |
| Identifier scope | Keep actor and target separate. Guest/home/resource tenant identifiers can differ. Use an object ID in its issuing tenant where available. Normalize UPN case for lookup, resolve known aliases explicitly, and keep the original. In Azure Monitor, use Entra `AADTenantId` on sign-ins and `AadTenantId` on Graph activity where available. Generic Log Analytics `TenantId` can identify the workspace. |
| Results | Interpret per source. Sign-in `ResultType`, Entra audit `Result`, Purview result, and Conditional Access policy status are different fields. An audit event can represent an attempted change. A successful sign-in or MFA claim alone does not establish legitimate or unauthorized use. |

## Correlate

1. Prefer documented cross-plane identifiers when available: Entra sign-in `UniqueTokenIdentifier` → Graph `SignInActivityId` for an individual request, or corresponding `SessionId` for session-level linkage. These are identifiers, separate from any credential. Match within the relevant tenant and time bounds, checking account, resource, app, and result. A linked session can contain legitimate and unauthorized activity.
2. Use a source-native ID to distinguish records. Use a matching CorrelationId to group related requests only where the sources document that relationship. Never equate session, correlation, token, and event identifiers. Scope email delivery pivots by recipient and tenant; distinguish Defender `NetworkMessageId` from header `InternetMessageId`.
3. Without an exact key, combine tenant-scoped identity, app/resource, operation, time, and independent context. Check shared NAT, VPN, proxy, privacy relay, workload architecture, device changes, automation, approved apps, and approved support work. Treat contextual joins as tentative; preserve unmatched rows.
4. Cross-check file and mailbox observations using resource ownership, actor/app, and the relevant operation. A user who was targeted by a phishing message is not automatically compromised. Report exposure by observed operation and affected scope; avoid equating audit access with human reading or confirmed third-party transfer.

## Classify each claim

| Status | Criteria |
|---|---|
| Confirmed | Authoritative event or independent corroboration directly establishes the specific claim, and material alternative explanations are resolved. Unauthorized attribution requires context supporting unauthorized use. |
| Highly likely | Multiple independent lines converge, but direct evidence or attribution is incomplete. |
| Suspected | Plausible signal with limited evidence or a meaningful benign alternative. |
| Not observed | Scoped search covered the required evidence with sufficient fidelity; state scope and observation window in the same sentence. |
| Inconclusive | Required evidence is unavailable, incomplete, ambiguous, or contradictory. |

Use high, medium, or low confidence and explain why. Severity reflects impact and urgency. Use Critical for supported ongoing high-impact compromise (for example privileged or multi-account activity or active payment fraud); High for credible material unauthorized access or durable persistence; Medium for a suspicious lead needing prompt triage; Low for a supported benign explanation or low-impact issue. Use the organization's policy if provided, and keep incident status separate from confidence in an individual finding.

Sources: [Entra linkable identifiers](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-track-linkable-identifiers), [noninteractive sign-ins](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-noninteractive-sign-ins), [Entra retention](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention), [Purview retention policies](https://learn.microsoft.com/en-us/purview/audit-log-retention-policies).
