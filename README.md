# IdentityTrace | Microsoft 365 Compromise Investigator

IdentityTrace is a read-only Agent Skill for security teams investigating possible Microsoft 365 and Microsoft Entra ID account compromise. It turns a bounded set of exported evidence into an incident timeline, scoped findings, an assessment of what remains unknown, and concrete next steps for the responder.

## What it covers

- Device-code phishing.
- Suspected session theft and adversary-in-the-middle phishing.
- Help-desk social engineering and account resets.
- Unauthorized MFA or passkey enrollment.
- Suspicious OAuth consent and app permissions.
- Business email compromise, including mailbox rules, delegation, and forwarding.

IdentityTrace accepts JSON, NDJSON, CSV, and pasted excerpts from Entra, Purview, Exchange, Defender, ITSM, email security, or a SIEM. It works from evidence you supply and does not require an MCP server, a Tenable account, a Microsoft connector, credentials, Python, or an installed SIEM. A supported assistant must be able to read the skill folder and the scoped case materials. Tenant roles, log streams and licenses apply when the analyst collects optional evidence independently.

## Install

Copy the entire [`identitytrace-m365-investigator/`](identitytrace-m365-investigator/) directory into the client’s project skills directory. Keep its directory name and supporting files.

| Client | Project path | Invoke |
|---|---|---|
| Claude Code | `.claude/skills/identitytrace-m365-investigator/` | `/identitytrace-m365-investigator` |
| Codex | `.agents/skills/identitytrace-m365-investigator/` | `$identitytrace-m365-investigator` or select it with `/skills`. |

See the [Claude Code skill guide](https://code.claude.com/docs/en/skills) and the [Codex skill guide](https://learn.chatgpt.com/docs/build-skills).

## Run your first case

1. Use the synthetic device-code fixture in [tests/fixtures/01-device-code.json](tests/fixtures/01-device-code.json). For a real case, place only the approved exports or redacted excerpts in your incident workspace. Include the tenant, subject identifiers, timezone, UTC query window, source coverage, and any completed response actions.
2. Invoke the skill and name the files to analyze. Example prompt:

   > Triage the supplied device-code case. Cite the source records, separate confirmed behavior from the suspected access vector, and list up to three next steps.

3. Ask for a full report, executive summary, read-only follow-up queries, or containment verification as needed. See the [test scenarios](tests/README.md) for repeatable checks.

## Outputs

| Request | Output |
|---|---|
| Triage | Incident verdict, severity, cited findings, strongest alternative, and immediate next steps. |
| Full investigation | Evidence coverage, UTC timeline, status and confidence by finding, affected identities and resources, impact and persistence, and recommended actions. |
| Queries | Analyst-run Microsoft Sentinel, Defender XDR, Purview, Exchange, or Graph collection guidance. |
| Containment verification | Action state, supporting records, observation window, and remaining gaps. |

Start with [SKILL.md](identitytrace-m365-investigator/SKILL.md). The [query library](identitytrace-m365-investigator/references/microsoft-queries.md) identifies the platform and data prerequisites for each collection step.

## Data handling and limitations

The skill package contains no runtime scripts, connector credentials, hooks, or configured outbound destinations. Its instructions limit analysis to supplied evidence and ask the analyst to run optional queries in approved Microsoft consoles. The host assistant's handling of uploaded evidence follows that host's configuration and agreements. Use a workspace approved for the data and minimize or redact personal information and sensitive content. Keep real evidence outside any public repository.

IdentityTrace relies on collector scope, correct timestamps, schema, retention, ingestion, and licensing. Historical audit records and current configuration snapshots answer different questions. A signed-in user, a new IP, or a successful MFA claim cannot establish unauthorized activity on its own. Missing logs may prevent scoping impact or verifying containment. Findings need analyst review.

The sample cases are synthetic. Microsoft query identifiers and fields were checked against public documentation. The queries have not been executed against a live Microsoft tenant. Use them as starting points and confirm scope and results for your deployment.

## License

[MIT](LICENSE)
