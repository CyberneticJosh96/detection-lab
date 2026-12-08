# Detection Lab

A hands on detection engineering lab: threat hunts written as code in KQL, mapped to MITRE ATT&CK, and run against synthetic Entra ID style logs in Azure Data Explorer.

## Why I built this

I'm a cybersecurity analyst at a regulated community bank. I investigate alerts regularly, but I wanted to practice the engineering side: building detections the way security teams do, in version control, documented, reviewed, and eventually tested automatically.

Everything here runs on free tooling and synthetic data. Nothing comes from my employer.

## Setup

- **Azure Data Explorer free cluster.** Same query language (KQL) as Microsoft Sentinel and Defender, with no Azure subscription needed.
- **Two tables** loaded from `data/`:
  - `SigninLogs`: 2,175 sign in events
  - `AuditLogs`: 26 directory changes
- **14 days** of activity, Nov 23 to Dec 6, 2026, for 20 users in a fictional tenant.
- **Attack activity is planted in the data.** The hunts have to find it.
- **All IP addresses** come from the RFC 5737 documentation ranges, so none of them belong to a real network.

## Repo layout

| Folder | What's in it |
|---|---|
| `detections/` | One `.kql` file per hunt, each with a header: ATT&CK mapping, data source, logic, tuning notes |
| `data/` | The synthetic CSVs |
| `results/` | Exported output of each hunt |

## Hunts

| # | Hunt | ATT&CK | Status |
|---|---|---|---|
| 01 | Brute force followed by successful sign in | T1110.001, T1078.004 | Done |
| 02 | New guest accounts | T1136.003 | Next |

## Hunt 01: what it found

The detection flags any user and IP pair with 10 or more failed logins and a successful login after the first failure.

It returned one result: **m.chen@lab.contoso.com from 203.0.113.45**.

- **28 failed logins** on Dec 3 between 07:41:12 and 07:49:45 UTC, about one every 20 seconds. No person types that fast.
- **Two successful logins** from the same IP right after: 07:50:11 to Office 365 Exchange Online and 07:55:12 to the Azure Portal.
- **The user agent was `python-requests`**, while the client app field claimed "Browser." A script presenting itself as browser traffic.

I pivoted from the alert to the attacker's successful sign ins with this investigation query:

```kql
SigninLogs
| where UserPrincipalName == "m.chen@lab.contoso.com" and IPAddress == "203.0.113.45" and ResultType == 0
```

This query lives here instead of in `detections/` because its specific to this one user/incident. A detection should stay generic.

## What I learned

- **My first version missed the attack.** It grouped events into 10 minute windows. All 28 failures landed in the 07:40 window, and the success came at 07:50:11, eleven seconds into the next one. Neither window met the rule on its own, so it returned nothing. Fixed windows have edges, and attacks don't line up with them. I rebuilt the rule to compare the first failure time with the last success time for each user and IP.
- **Filter on result codes, not description text.** Codes are exact; wording changes.
- **Detections and investigation queries are different things.** One finds patterns across everyone; the other answers questions about one incident.

## Next

- Hunt 02: new guest accounts
- More hunts: password spraying, legacy authentication without MFA
- Add a check to Hunt 01 for how fast the failures happened
- Convert the hunts to Sigma rules and add automated tests on every push
- An EDR lab with Wazuh and Atomic Red Team

## How this was built

I wrote every query. Claude generated the synthetic data and tutored me through KQL as I built.
