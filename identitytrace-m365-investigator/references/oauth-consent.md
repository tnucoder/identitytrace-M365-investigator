# Malicious OAuth consent

**Question.** What permissions were granted, to which principal and resource, and what did the application actually access?

1. Collect relevant Entra ApplicationManagement audit events and the successful or failed result. Identify initiator, client application ID, client service-principal object ID, resource service-principal object ID, grant or assignment ID, scope or role, and tenant. Names alone are insufficient identifiers.
2. Distinguish delegated grants from app-only role assignments. For delegated grants, identify principal-specific versus tenant-wide consent, including principal ID when applicable. For app-only access, resolve the assigned role ID against the resource service principal and verify its meaning.
3. Compare against approved publisher, known service principal, requested scopes, expected usage, and change ticket. Publisher verification by itself cannot establish authorization.
4. Separate observed historical consent, effective current permissions, and observed activity. Use relevant sign-in and Graph/workload evidence to trace activity by app and principal. Graph telemetry reflects covered Graph requests, so assess service-specific access separately. Report possible reach from permissions and confirmed reach from logs as separate findings.
5. If revocation is reported, verify each scoped grant or app-role assignment and review subsequent access. Check related service-principal credential or ownership changes when audit evidence supports that branch.

[Microsoft Entra permission grant audit](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/app-perms-audit-logs) · [Graph delegated permission grants](https://learn.microsoft.com/en-us/graph/api/oauth2permissiongrant-list?view=graph-rest-1.0)
