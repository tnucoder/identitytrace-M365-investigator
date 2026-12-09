# MITRE ATT&CK mapping

Use a technique only when the case establishes the behavior described by that technique. Cite case evidence and distinguish confirmed and hypothesized mappings. Keep a possible vector out of confirmed mapping.

| Technique | Evidence threshold |
|---|---|
| [T1566.002 Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/) | A targeted phishing message containing the related link. A device-code sign-in by itself is insufficient. |
| [T1598.004 Spearphishing Voice](https://attack.mitre.org/techniques/T1598/004/) | A voice phishing attempt to elicit information or authentication action, corroborated by the call report and related case context. |
| [T1528 Steal Application Access Token](https://attack.mitre.org/techniques/T1528/) | Evidence supports unauthorized acquisition of an application access token. Protocol or consent alone does not establish theft. |
| [T1550.001 Application Access Token](https://attack.mitre.org/techniques/T1550/001/) | Evidence supports use of an application access token as alternate authentication. |
| [T1539 Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/) and [T1550.004 Web Session Cookie](https://attack.mitre.org/techniques/T1550/004/) | Evidence supports cookie theft or cookie reuse respectively. A generic session anomaly supports neither mapping as confirmed. |
| [T1078.004 Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/) | Unauthorized use of a valid cloud account is supported. An attempted login or user targeting alone is insufficient. |
| [T1098.001 Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/) | Evidence supports addition of a cloud credential, for example an unauthorized user authentication factor. |
| [T1098.002 Additional Email Delegate Permissions](https://attack.mitre.org/techniques/T1098/002/) and [T1098.003 Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/) | The evidence establishes an unauthorized mailbox delegation or a qualifying unauthorized cloud role assignment respectively. Assess delegated OAuth consent independently. |
| [T1556.006 Multi-Factor Authentication](https://attack.mitre.org/techniques/T1556/006/) | Evidence supports modification of MFA as an authentication control. Evaluate rule changes and added credentials separately. |
| [T1114.002 Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/) and [T1114.003 Email Forwarding Rule](https://attack.mitre.org/techniques/T1114/003/) | Evidence supports unauthorized remote collection or an unauthorized forwarding rule respectively. Record delivery and data impact separately. |
