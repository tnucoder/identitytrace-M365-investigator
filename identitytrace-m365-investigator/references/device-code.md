# Device-code phishing

**Question.** Did a user legitimately authorize a device, or did a suspicious prompt result in unauthorized access?

1. Collect the user report and mail delivery metadata. Establish the exact UTC window, tenant, recipient, and relevant known workflow or help-desk activity. Label messages delivered to others as targeting until their sign-ins and activity are assessed.
2. Search interactive and noninteractive sign-ins. Capture protocol, original transfer method when available, status, app and resource IDs, Conditional Access details, client, device, session ID, and UTI. Record failed and blocked events. Distinguish direct device-code use from later protocol-tracked requests.
3. Correlate the confirmed flow with downstream Graph, mailbox, or files evidence. Use exact session or request linkage where documented. A validated app name, MFA claim, or successful flow cannot identify who controlled subsequent activity.
4. Compare against approved device enrollment, command-line tooling, and shared-device workflows. Look for the user or system owner's confirmation of the expected app and timing. A shared egress IP or device-code flow alone does not establish misuse.
5. Identify related targeted recipients by scoped message identifiers. Investigate downstream behavior only for accounts within the approved scope. When relevant, recommend evaluating device-code restrictions through the organization's Conditional Access change process.

**Report separately:** message delivery, observed authentication flow, whether it succeeded, unauthorized use, downstream access, additional targets, and collection gaps.

[Microsoft Entra authentication flows](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows)
