# Microsoft investigation query library

- [Sentinel and Azure Monitor](#sentinel-and-azure-monitor) — Q1 sign-ins/device code, Q2 identity audit, Q3 OAuth audit, Q4 Graph activity, Q5 Microsoft 365 audit, Q6 OAuth app sign-ins.
- [Defender XDR](#defender-xdr) — Q7 message and recipient scope, Q8 post-delivery activity, Q9 exact URL metadata associated with a message.
- [Purview, Exchange Online, and Graph](#purview-exchange-online-and-graph) — export and current-state procedures.

These searches are for an analyst with authorized read permissions. Replace all example dates and IDs. Use a half-open UTC interval `[start, stop)` with an explicit tenant/workspace. Review query literals against case metadata. Start with a short window around the trigger and expand in bounded increments. Confirm each table is ingested and check its column coverage, retention, and result limits. Export complete result sets or disclose paging/truncation. Each query is independent. The examples use reserved domains and placeholder object IDs.

## Sentinel and Azure Monitor

### Q1 · User sign-ins and device-code lineage

Run in a workspace with the Entra interactive and noninteractive diagnostic streams. Set `deviceCodeOnly = true` for a targeted second pass. Run only the available branch if a table is absent, and record the missing stream. `kind=outer` unions both tables while retaining source name. Export the results before narrowing, if possible.

```kusto
let start = datetime(2026-01-15T14:00:00Z);
let stop = datetime(2026-01-15T16:00:00Z);
let tenant = "00000000-0000-0000-0000-000000000002";
let account = "sam@example.invalid";
let deviceCodeOnly = false;
union kind=outer withsource=Source SigninLogs, AADNonInteractiveUserSignInLogs
| where AADTenantId =~ tenant
| where TimeGenerated >= start - 1d and TimeGenerated < stop + 1d
| where UserPrincipalName =~ account
| extend EventTime = coalesce(CreatedDateTime, TimeGenerated),
         Protocol = tostring(column_ifexists("AuthenticationProtocol", "")),
         OriginalTransfer = tostring(column_ifexists("OriginalTransferMethod", ""))
| where EventTime >= start and EventTime < stop
| where not(deviceCodeOnly)
    or Protocol in~ ("deviceCode", "device code flow")
    or OriginalTransfer in~ ("deviceCode", "device code flow")
| project EventTime, TimeGenerated, Source, Id, UserId, UserPrincipalName,
          AppId, AppDisplayName, ResourceDisplayName, IPAddress, ClientAppUsed,
          ResultType, ResultDescription, ConditionalAccessStatus,
          Protocol, OriginalTransfer, AuthenticationDetails, DeviceDetail,
          CorrelationId, SessionId, UniqueTokenIdentifier
| order by EventTime asc
```

When a trusted object ID is available, filter by `UserId` instead of UPN, within the correct tenant. The `TimeGenerated` guard is a query budget heuristic. Widen it, or remove it if ingestion lag is unknown, and disclose the actual guard. Check raw protocol values when the normalized export labels differ. Managed refreshes may share context with original authentication. Review complete unfiltered results for downstream activity.

### Q2 · Identity audit by target or initiating user

```kusto
let start = datetime(2026-01-15T14:00:00Z);
let stop = datetime(2026-01-15T16:00:00Z);
let tenant = "00000000-0000-0000-0000-000000000002";
let objectId = "00000000-0000-0000-0000-000000000001";
let account = "sam@example.invalid";
AuditLogs
| where AADTenantId =~ tenant
| where TimeGenerated >= start - 1d and TimeGenerated < stop + 1d
| extend EventTime = coalesce(ActivityDateTime, TimeGenerated),
         ActorObjectId = tostring(InitiatedBy.user.id),
         ActorUPN = tostring(InitiatedBy.user.userPrincipalName)
| where EventTime >= start and EventTime < stop
| mv-expand Target = TargetResources
| extend TargetObjectId = tostring(Target.id),
         TargetUPN = tostring(Target.userPrincipalName)
| where TargetObjectId =~ objectId or TargetUPN =~ account
     or ActorObjectId =~ objectId or ActorUPN =~ account
| project EventTime, Id, CorrelationId, Category, ActivityDisplayName, Result,
          ResultReason, ActorObjectId, ActorUPN, ActorApp = InitiatedBy.app,
          TargetObjectId, TargetUPN, Target
| order by EventTime asc
```

Each target row can reference the same audit record. Deduplicate case-event counts by native ID. For an actor-only search, omit the `mv-expand` and target expressions so events with empty target arrays remain visible. For scoped verification, look for audit activity during the entire interval and compare against ticket and effective configuration evidence.

### Q3 · OAuth consent and permissions audit

```kusto
let start = datetime(2026-01-15T14:00:00Z);
let stop = datetime(2026-01-15T16:00:00Z);
let tenant = "00000000-0000-0000-0000-000000000002";
AuditLogs
| where AADTenantId =~ tenant
| where TimeGenerated >= start - 1d and TimeGenerated < stop + 1d
| extend EventTime = coalesce(ActivityDateTime, TimeGenerated)
| where EventTime >= start and EventTime < stop
| where Category =~ "ApplicationManagement"
| where ActivityDisplayName contains "consent"
     or ActivityDisplayName contains "delegated permission grant"
     or ActivityDisplayName contains "app role assignment"
| project EventTime, Id, CorrelationId, ActivityDisplayName, Result,
          ResultReason, InitiatedBy, TargetResources, AdditionalDetails
| order by EventTime asc
```

Use a short initial window. On larger tenants, bound collection to the app or principal when a known identifier is present in the event payload. Compare candidate operation names with the tenant export and include unfiltered ApplicationManagement audit events within a narrow window if naming differs. Inspect modified properties and resolve service principal and grant IDs separately.

### Q4 · Graph activity linked to a sign-in or session

Replace either the UTI/request key or the session identifier, or both if known. Supply the correct Entra tenant. This query exposes request paths, which can contain sensitive identifiers. Minimize them in shared outputs.

```kusto
let start = datetime(2026-01-15T14:00:00Z);
let stop = datetime(2026-01-15T16:00:00Z);
let tenant = "00000000-0000-0000-0000-000000000002";
let uti = "";
let session = "00000000-0000-0000-0000-000000000003";
MicrosoftGraphActivityLogs
| where TimeGenerated >= start and TimeGenerated < stop
| where AadTenantId =~ tenant
| where (isnotempty(uti) and SignInActivityId == uti)
     or (isnotempty(session) and SessionId == session)
| extend MatchType = iff(isnotempty(uti) and SignInActivityId == uti,
                         "request", "session")
| project TimeGenerated, RequestId, MatchType, SignInActivityId, SessionId,
          UserId, AppId, ServicePrincipalId, RequestMethod, RequestUri, ResponseStatusCode
| order by TimeGenerated asc
```

A session match is broader than a request match. Review response status, app, tenant, actor, resource, and operation. For app-only investigation, scope to a verified client `ServicePrincipalId` in the same tenant and interval. Query output covers Graph telemetry for the interval and does not enumerate all Microsoft 365 workloads.

### Q5 · Mailbox and file audit by owner or actor

```kusto
let start = datetime(2026-01-15T14:00:00Z);
let stop = datetime(2026-01-15T16:00:00Z);
let tenant = "00000000-0000-0000-0000-000000000002";
let account = "sam@example.invalid";
OfficeActivity
| where OfficeTenantId =~ tenant
| where TimeGenerated >= start and TimeGenerated < stop
| where UserId =~ account or MailboxOwnerUPN =~ account
| where Operation in~ (
    "MailItemsAccessed", "Send", "SendAs", "SendOnBehalf",
    "New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Remove-InboxRule",
    "Set-Mailbox", "Add-MailboxPermission", "Remove-MailboxPermission",
    "Add-RecipientPermission", "Remove-RecipientPermission",
    "FileAccessed", "FileDownloaded", "FileSyncDownloadedFull",
    "SharingSet", "AnonymousLinkCreated", "SharingInvitationCreated"
)
| project TimeGenerated, OfficeId, OfficeWorkload, Operation, UserId,
          MailboxOwnerUPN, ClientIP, ResultStatus, OfficeObjectId,
          Parameters, OperationProperties, AppAccessContext
| order by TimeGenerated asc
```

For file activity by an unexpected actor, pivot separately on the exact resource or object ID within the approved scope. For mailbox content, access type, rule details, and owner/actor mismatches, inspect the original Purview payload. Some workloads use payload properties such as item ID, actor or target beyond the projected columns. Operation coverage varies. If the query returns no records, check unfiltered operations in a narrow window and confirm the source connector captures the operation.

### Q6 · Service principal sign-ins for an OAuth case

```kusto
let start = datetime(2026-01-15T14:00:00Z);
let stop = datetime(2026-01-15T16:00:00Z);
let tenant = "00000000-0000-0000-0000-000000000002";
let principal = "00000000-0000-0000-0000-000000000004";
AADServicePrincipalSignInLogs
| where AADTenantId =~ tenant
| where TimeGenerated >= start and TimeGenerated < stop
| where ServicePrincipalId =~ principal
| project TimeGenerated, CreatedDateTime, Id, ServicePrincipalId, AppId, ResourceDisplayName,
          ResultType, IPAddress, CorrelationId
| order by TimeGenerated asc
```

Use the correct Entra tenant and diagnostic stream. Treat TimeGenerated as the search field; retain the native CreatedDateTime for the event timeline if it differs. Use Q1 to investigate user-delegated activity, adjusting the user and app filters with the actual case identifiers. A service-principal sign-in is an authentication observation. Pair it with Q4 or appropriate workload audit data for observed operations.

## Defender XDR

### Q7 · Message and recipient scope

Replace the placeholder with a verified, case-scoped `NetworkMessageId`. If the seed is a raw internet message ID, first filter `EmailEvents` on `InternetMessageId`, window, and known recipient to resolve the right message.

```kusto
let start = datetime(2026-01-15T14:00:00Z);
let stop = datetime(2026-01-15T16:00:00Z);
let message = "REPLACE_WITH_VERIFIED_NETWORK_MESSAGE_ID";
EmailEvents
| where Timestamp >= start and Timestamp < stop
| where NetworkMessageId == message
| project Timestamp, NetworkMessageId, InternetMessageId, RecipientEmailAddress,
          SenderFromAddress, SenderMailFromAddress, DeliveryAction, DeliveryLocation,
          EmailDirection, ReportId
| order by Timestamp asc
```

### Q8 · Post-delivery actions for the same message

```kusto
let start = datetime(2026-01-15T14:00:00Z);
let stop = datetime(2026-01-15T16:00:00Z);
let message = "REPLACE_WITH_VERIFIED_NETWORK_MESSAGE_ID";
EmailPostDeliveryEvents
| where Timestamp >= start and Timestamp < stop
| where NetworkMessageId == message
| project Timestamp, NetworkMessageId, RecipientEmailAddress, ActionType,
          Action, ActionResult, ReportId
| order by Timestamp asc
```

Post-delivery success describes mail action results within Defender coverage and does not verify account containment.

### Q9 · Associated link metadata for a specific message

```kusto
let start = datetime(2026-01-15T14:00:00Z);
let stop = datetime(2026-01-15T16:00:00Z);
let message = "REPLACE_WITH_VERIFIED_NETWORK_MESSAGE_ID";
EmailUrlInfo
| where Timestamp >= start and Timestamp < stop
| where NetworkMessageId == message
| project Timestamp, NetworkMessageId, UrlDomain, UrlLocation, ReportId
| order by Timestamp asc
```

This lists recorded URL metadata. It neither follows the destination nor establishes clicks. Corroborate reported clicks from approved web, endpoint, or email security telemetry.

## Purview, Exchange Online, and Graph

### Purview Audit

In the Purview portal, bound the UTC window and export selected activities. Microsoft documents `-UserIds` as users who performed the action. For mailbox-owner scoping, confirm the mailbox owner inside the audit payload, use supported portal filters where appropriate, and repeat with a narrow activity/time slice without an actor filter when a delegate or admin could be involved. Keep the raw audit ID and operation body.

In an already authorized Exchange Online PowerShell session, this example retrieves one page within the interval. Use the same filters, session ID and `ReturnLargeSet` on each subsequent call. That mode is unsorted and capped at 50,000 results per session. Deduplicate by native ID, scope to the intended half-open window after collection, and split capped windows. Preserve gaps if collection is interrupted.

```powershell
$start = [datetime]::new(2026, 1, 15, 14, 0, 0, [DateTimeKind]::Utc)
$stop = [datetime]::new(2026, 1, 15, 16, 0, 0, [DateTimeKind]::Utc)
$session = [guid]::NewGuid().ToString()
Search-UnifiedAuditLog -StartDate $start -EndDate $stop -UserIds 'sam@example.invalid' `
  -Operations MailItemsAccessed,New-InboxRule,Set-InboxRule,UpdateInboxRules,Send,SendAs,SendOnBehalf `
  -SessionId $session -SessionCommand ReturnLargeSet -ResultSize 5000
```

### Exchange Online configuration

Run in an analyst's existing, approved session. Capture snapshot time, RBAC coverage, and mailbox owner. Compare inventory to a known-good baseline and to audit history. Where a mailbox folder delegate is in scope, resolve the correct localized folder identity before reviewing folder permissions.

```powershell
$mailbox = 'sam@example.invalid'
Get-InboxRule -Mailbox $mailbox -IncludeHidden |
  Select-Object Identity, Name, Enabled, Description
Get-Mailbox -Identity $mailbox |
  Select-Object PrimarySmtpAddress, ForwardingAddress, ForwardingSmtpAddress,
    DeliverToMailboxAndForward, GrantSendOnBehalfTo
Get-MailboxPermission -Identity $mailbox
Get-RecipientPermission -Identity $mailbox
```

### Microsoft Graph collection recipes

Use endpoint-specific least-privileged access approved for the analyst. Follow each documented `@odata.nextLink` when present. Record actual API version, filters and capture time. Scope objects client-side if an endpoint does not support the intended filter. Preserve the source JSON. Read documentation for the role and permissions before using the endpoints.

| Evidence | Read-only endpoint or recipe |
|---|---|
| User sign-in evidence | `GET /v1.0/auditLogs/signIns` with a bounded `createdDateTime` filter and validated user ID. Prefer the separate Entra streams for dependable interactive/noninteractive coverage. Microsoft documents `signInEventTypes` filtering on the beta list method. Beta is optional and subject to change. |
| Identity and app audit | `GET /v1.0/auditLogs/directoryAudits` with a bounded `activityDateTime` filter. Resolve target resources and initiator from the results. |
| Current methods | `GET /v1.0/users/{user-object-id}/authentication/methods`. Record types and relevant method identifiers and redact personal contact information. |
| Current delegated grants | `GET /v1.0/oauth2PermissionGrants?$filter=clientId eq '{client-service-principal-object-id}'`. `clientId` here is the client service principal object ID. Retain grant ID, consent type, principal, resource and scopes. |
| Current app-only roles | `GET /v1.0/servicePrincipals/{client-service-principal-object-id}/appRoleAssignments`. Resolve `resourceId` using `GET /v1.0/servicePrincipals/{resource-service-principal-object-id}` and match the assignment's `appRoleId` to the resource's `appRoles`. |

## Microsoft references

- Azure Monitor schemas: [SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs), [AADNonInteractiveUserSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs), [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity), [AADServicePrincipalSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs).
- Defender schemas: [EmailEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table), [EmailPostDeliveryEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailpostdeliveryevents-table), [EmailUrlInfo](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailurlinfo-table).
- Purview and Exchange: [audit activities](https://learn.microsoft.com/en-us/purview/audit-log-activities), [MailItemsAccessed](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts), [Search-UnifiedAuditLog](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/search-unifiedauditlog), [Get-InboxRule](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/get-inboxrule).
- Graph: [sign-ins v1.0](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0), [sign-ins beta](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-beta), [directory audits](https://learn.microsoft.com/en-us/graph/api/directoryaudit-list?view=graph-rest-1.0), [authentication methods](https://learn.microsoft.com/en-us/graph/api/authentication-list-methods?view=graph-rest-1.0), [delegated grants](https://learn.microsoft.com/en-us/graph/api/oauth2permissiongrant-list?view=graph-rest-1.0), [app-role assignments](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignments?view=graph-rest-1.0).
