# Business email compromise

**Question.** Which mailbox actions, messages, recipients, and downstream risks are directly supported?

1. Identify mailbox owner, delegates, actors, aliases, and relevant thread identifiers. Compare sign-in and user report with Purview audit and current Exchange configuration.
2. Review mailbox access, rule creation/update/removal, forwarding, delegation, and send activity. In a tenant with applicable audit coverage, parse `MailItemsAccessed` audit payloads for Bind versus Sync, identity context, mailbox, client and session details when present. Sync can implicate broader folder scope. Bind shows logged item access, not a person's reading or a confirmed transfer. Report availability and filtering limitations.
3. Compare inbox rules, mailbox-level forwarding, delegation, and forwarding recipients with known approved configuration. Search owner and actor independently if appropriate. An admin or delegate may change a mailbox without appearing as its owner in the audit actor field.
4. Correlate with message trace or Defender delivery by appropriate message identifiers and recipient. Distinguish sender spoofing, approved delegation, and actual compromise. An audit success or a forwarding rule alone does not establish delivery, exfiltration, or financial loss.
5. Escalate a credible active fraudulent thread or transaction to the appropriate responder and finance/fraud owner. Verify that the malicious settings were removed and that post-action audit and message trace cover the suspected activity.

[Microsoft MailItemsAccessed investigation guidance](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts) · [Microsoft Purview audit activities](https://learn.microsoft.com/en-us/purview/audit-log-activities)
