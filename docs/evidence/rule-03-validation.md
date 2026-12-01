# Rule 3 Validation: User Added to Local Administrators Group

## Summary
| Field | Value |
|---|---|
| Rule | User Added to Local Administrators Group |
| Severity | High |
| MITRE ATT&CK | Persistence and Privilege Escalation: T1098 (Account Manipulation) |
| Data source | SecurityEvent, Event ID 4732 (via AMA + DCR) |
| Deployed with | Terraform (`rules.tf`) |
| Result | Passed: alert generated |

## Why this rule matters
Adding an account to a privileged local group is a common way for an attacker to keep access and gain more control. Windows records Event 4732 each time a member is added to a security-enabled local group.

## Test performed
- **Date:** 2026-11-11 02:06 UTC (2026-11-10, 6:06 PM Pacific)
- **Host:** vm-dac-test (isolated test VM in my own Azure tenant)
- **Action:** Added a local test user to the Administrators group on the VM (exact command not recorded)
- **Expected:** Event 4732 in Sentinel, then the hourly rule fires and creates a High alert

## Detection logic
```kql
SecurityEvent
| where EventID == 4732
| where TargetUserName in ("Administrators", "Remote Desktop Users", "Backup Operators")
| project TimeGenerated, Computer, SubjectUserName, MemberName, MemberSid, TargetUserName, Activity
```

**Engineering note:** Event 4732 fires for every local group, not only privileged ones. My test also produced a 4732 for the Users group (02:06:38 UTC), so the rule filters on `TargetUserName` to alert only on the three privileged groups.

## Results
- Event 4732 arrived in Sentinel at 2026-11-11 02:06:51 UTC: Computer = vm-dac-test, SubjectUserName = azureuser (who made the change), TargetUserName = Administrators
- Alert "User Added to Local Administrators Group" generated at 2026-11-11 03:04:47 UTC, severity High, tactics Persistence and PrivilegeEscalation
- Time from event to alert: about 58 minutes (the rule runs hourly: `query_frequency = PT1H`)
- Entities mapped: Host from Computer, Account from SubjectUserName

## Evidence
![Event 4732 in Sentinel](screenshots/2026-11-10_rule03-test-4732.png)
![Alert generated](screenshots/2026-11-10_rule03-alert.png)

## Limits and next steps
- The Account entity is the user who made the change, not the account that was added. In this test `MemberName` showed "-", so the added account is identified by `MemberSid`.
- Next: map `MemberSid` as a second entity and tune out expected admin changes.

## Lessons learned
- 4732 fires for every group, so filter on the target group or the rule will be noisy.
- A rule that runs hourly means alerts arrive up to an hour after the event.
- Check which user a mapped entity represents: the actor and the target are different accounts.