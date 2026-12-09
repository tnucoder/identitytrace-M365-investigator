# Help-desk social engineering

**Question.** Did a password or factor reset follow verified support procedures, and was it used for unauthorized access?

1. Obtain help-desk ticket time, requester as reported, support technician, approval, identity-verification outcome, channel, and target object ID. Check the verified user and technician independently via authorized records.
2. Locate matching Entra audit activity for reset, password change, Temporary Access Pass lifecycle, authentication method registration/removal, or session revocation as relevant. Capture initiated-by user or app, target, changes, outcome, and event time. Check on-premises AD or identity middleware for hybrid/password writeback events when relevant.
3. Keep ticket approval, technician execution, and actual requester identity separate. A legitimate technician can execute an unauthorized request. Compare tickets to raw audit records and the target's account of events.
4. Build a sequence around the reset with sign-ins, factor changes, known-device changes, mailbox and OAuth activity. Check for privileged role, another target, or repeated related tickets within authorized scope.
5. Verify subsequent containment with audit and current factor snapshots. If help-desk misuse is supported, highlight the specific verification control that failed and which follow-up evidence is still needed.

[Microsoft Entra audit activities](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
