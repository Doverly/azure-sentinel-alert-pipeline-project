<!-- Derek | 2026 -->
<!-- STUDY-GUIDE.md -->

# Study Guide — Azure Sentinel Alert Pipeline

This is your reference material for understanding what this project does, why it's built the way it is, and how to talk about it. Work through each section before our next call.

---

## 1. What Is Azure Sentinel

Azure Sentinel is Microsoft's cloud-native SIEM (Security Information and Event Management) platform. A SIEM is the central nervous system of a SOC — it collects logs from every source in the environment, lets analysts search and correlate those logs, runs automated detection rules, and creates incidents when something suspicious happens.

Sentinel is built on top of **Azure Monitor Log Analytics**. Here's the stack from bottom to top:

```
┌─────────────────────────────────────────────────┐
│          Azure Sentinel (SIEM layer)            │
│  Analytics rules, incidents, workbooks, SOAR    │
├─────────────────────────────────────────────────┤
│        Log Analytics Workspace (storage)        │
│  Tables: SigninLogs, AuditLogs, AzureActivity   │
├─────────────────────────────────────────────────┤
│        Azure Monitor (ingestion layer)          │
│  Data connectors, diagnostic settings, agents   │
├─────────────────────────────────────────────────┤
│              Data Sources                       │
│  Azure AD, Azure resources, on-prem servers,    │
│  firewalls, endpoints, 3rd-party tools          │
└─────────────────────────────────────────────────┘
```

**Key concepts to know:**

- **Log Analytics Workspace** — the actual database where all the logs live. Every query you run goes against a workspace. The `workspace_id` in our `config.yaml` points to one of these.
- **Data Connectors** — how logs get into the workspace. Azure AD sign-in logs, Azure activity logs, and audit logs all have built-in connectors you flip on. Third-party tools (firewalls, EDR, etc.) connect through Syslog, CEF, or custom APIs.
- **Analytics Rules** — automated detection queries that run on a schedule. Our YAML rules are the same concept, just executed by our pipeline instead of the Sentinel UI.
- **Incidents** — when a rule fires, it creates an incident assigned to an analyst. Our pipeline generates the same structured tickets.

**Why this matters for Cloud Security Engineer roles:** Every Azure-heavy org uses Sentinel or is migrating to it. Understanding how data flows from source → workspace → detection → incident is the core of the security monitoring domain on the AZ-500 exam and comes up in every cloud security interview.

---

## 2. KQL — The Language Behind the Detections

KQL (Kusto Query Language) is what you use to query data in Log Analytics. It looks like SQL at first glance but works differently. SQL is declarative ("give me the result"), KQL is pipelined ("take this data, do this, then do this, then do this").

**The pipe model:**

Every KQL query starts with a table name and then chains operations using the pipe character `|`. Data flows left to right, top to bottom, through each operator. Each pipe transforms the data for the next one.

```
TableName
| operator1
| operator2
| operator3
```

**KQL vs SQL — the key differences:**

| Concept | SQL | KQL |
|---------|-----|-----|
| Start with | `SELECT ... FROM table` | `TableName` (table comes first) |
| Filter | `WHERE column = value` | `where column == value` (double equals) |
| Group | `GROUP BY` | `summarize ... by ...` |
| Sort | `ORDER BY` | `sort by` or `order by` |
| Limit | `LIMIT 10` | `take 10` |
| Time filter | `WHERE ts > NOW() - INTERVAL 1 HOUR` | `where TimeGenerated > ago(1h)` |
| Chaining | Subqueries, CTEs | Pipe operator `\|` |

**Walkthrough: Brute Force Rule (AS-001)**

Here's the full query from `rules/brute_force_signin.yaml`:

```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType != 0
| summarize FailureCount = count(),
            FirstFailure = min(TimeGenerated),
            LastFailure = max(TimeGenerated)
            by UserPrincipalName, IPAddress, Location
| where FailureCount >= 10
| order by FailureCount desc
```

Line by line:

- `SigninLogs` — start with the sign-in logs table. Every Azure AD sign-in event (success or failure) lands here. Each row is one sign-in attempt.
- `| where TimeGenerated > ago(1h)` — only look at the last hour of data. `ago(1h)` means "current time minus 1 hour." Without this, you'd scan the entire log history.
- `| where ResultType != 0` — filter to failures only. In Azure AD, `ResultType` 0 means success. Anything else (50126 = bad password, 50053 = locked account, 50057 = disabled account, etc.) is a failure.
- `| summarize ... by UserPrincipalName, IPAddress, Location` — group all the remaining rows by user + IP + location, then for each group calculate: how many failures (`count()`), when the first one was (`min(TimeGenerated)`), and when the last one was (`max(TimeGenerated)`). This collapses thousands of individual failure rows into one summary row per attacker-target pair.
- `| where FailureCount >= 10` — only keep groups with 10 or more failures. This is the detection threshold. Below 10 is probably someone mistyping their password. Above 10 in an hour from the same IP is a pattern.
- `| order by FailureCount desc` — worst offenders first.

**Walkthrough: MFA Fatigue Rule (AS-003)**

```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in (50074, 50158, 500121)
| summarize MfaPromptCount = count(),
            FirstPrompt = min(TimeGenerated),
            LastPrompt = max(TimeGenerated),
            SourceIPs = make_set(IPAddress)
            by UserPrincipalName, bin(TimeGenerated, 10m)
| where MfaPromptCount >= 5
| extend WindowMinutes = datetime_diff('minute', LastPrompt, FirstPrompt)
```

Line by line:

- `| where ResultType in (50074, 50158, 500121)` — filter to MFA-specific failure codes. 50074 = "user did not pass the MFA challenge." 50158 = "external security challenge not satisfied." 500121 = "authentication failed during strong authentication request." These three codes cover the scenario where the attacker has the correct password but the MFA step is blocking them.
- `| summarize ... by UserPrincipalName, bin(TimeGenerated, 10m)` — the `bin()` function is new here. It rounds each timestamp down to the nearest 10-minute bucket. So all MFA failures for the same user within the same 10-minute window get grouped together. This is how you detect a burst.
- `SourceIPs = make_set(IPAddress)` — `make_set()` collects all distinct IP addresses into a list. If the MFA prompts came from a single IP, it's one attacker. If from many IPs, it could be a botnet.
- `| extend WindowMinutes = datetime_diff('minute', LastPrompt, FirstPrompt)` — `extend` adds a new calculated column. This one shows how many minutes the MFA bombing lasted. 47 prompts over 83 minutes (like in our sample data) tells a clear story.

**Common KQL operators you'll see in Sentinel:**

| Operator | What It Does | Example |
|----------|-------------|---------|
| `where` | Filter rows | `where ResultType != 0` |
| `summarize` | Aggregate (like GROUP BY) | `summarize count() by UserPrincipalName` |
| `extend` | Add a calculated column | `extend Duration = End - Start` |
| `project` | Select specific columns (drop the rest) | `project TimeGenerated, User, IP` |
| `sort by` / `order by` | Sort results | `order by Count desc` |
| `take` | Limit output rows | `take 100` |
| `ago()` | Relative time | `ago(1h)`, `ago(7d)`, `ago(30m)` |
| `bin()` | Round time into buckets | `bin(TimeGenerated, 10m)` |
| `make_set()` | Collect distinct values into a list | `make_set(IPAddress)` |
| `dcount()` | Count distinct values | `dcount(Location)` |
| `has_any` | String contains any of a list | `where RoleName has_any ("Admin", "Global")` |
| `in` | Value is in a set | `where ResultType in (50074, 50158)` |
| `datetime_diff()` | Time difference | `datetime_diff('minute', End, Start)` |

---

## 3. MITRE ATT&CK Framework

MITRE ATT&CK is a knowledge base of adversary tactics and techniques based on real-world observations. It's the standard language for describing what attackers do. When a SOC analyst opens an incident, the MITRE tags immediately tell them where in the attack chain they are and what's likely to come next.

**Tactics** are the "why" — the adversary's goal at that stage of the attack. They move roughly left to right through the kill chain:

```
Recon → Initial Access → Execution → Persistence → Privilege Escalation
→ Defense Evasion → Credential Access → Discovery → Lateral Movement
→ Collection → Exfiltration → Impact
```

**Techniques** are the "how" — the specific method used to achieve that tactic. A single technique can serve multiple tactics.

**The ATT&CK tags in our rules:**

| Rule | Tactics | Techniques | What This Means |
|------|---------|-----------|----------------|
| AS-001 Brute Force | InitialAccess, CredentialAccess | T1110 (Brute Force) | The attacker is trying to get in by guessing passwords. This is the first stage. If they succeed, expect to see Persistence and Privilege Escalation next. |
| AS-002 Impossible Travel | InitialAccess | T1078 (Valid Accounts) | The attacker already has working credentials and is using them from a different location. They're past the guessing phase — they have a real login. |
| AS-003 MFA Fatigue | InitialAccess, CredentialAccess | T1621 (MFA Request Generation) | The attacker has the password but MFA is in the way. They're bombing the user with push notifications to get past the last gate. |
| AS-004 Privileged Role | PrivilegeEscalation, Persistence | T1098 (Account Manipulation) | The attacker is already inside and is giving themselves (or a compromised account) higher privileges. This is mid-chain — they're setting up for the real damage. |
| AS-005 Mass Deletion | Impact | T1485 (Data Destruction) | The attacker is executing the endgame: destroying resources. This is the last stage and the most urgent. |

**Why this matters in interviews:** When you describe a detection rule, tagging it with MITRE ATT&CK shows you understand not just the technical pattern but where it fits in the broader attack story. "This rule detects T1110 Brute Force under the Initial Access tactic" is a different level of answer than "this rule counts failed logins."

---

## 4. The Breaches Behind the Rules

Each rule maps to at least one real incident. Here's the deeper story behind each one.

### Lapsus$ (2022) — AS-001, AS-003

Lapsus$ was a threat group (mostly teenagers) that compromised Microsoft, Okta, Nvidia, Samsung, T-Mobile, and Uber in 2022. Their playbook:

1. Buy stolen credentials off the dark web or phish employees
2. Attempt sign-ins using the stolen passwords — this is the brute-force pattern AS-001 catches
3. If MFA blocks them, bombard the target with push notifications until they approve — this is the MFA fatigue pattern AS-003 catches
4. Once inside, look for internal tools, source code repos, and credentials stored in plaintext

The Uber breach specifically: in September 2022, an 18-year-old Lapsus$ affiliate bought an Uber contractor's password, then spammed MFA push prompts for over an hour. The contractor eventually tapped "approve." From there the attacker accessed Uber's Slack, AWS console, GCP console, and internal finance tools. Uber's security team learned about the breach when the attacker posted a message in the company Slack channel announcing they had compromised everything.

**What detection would have caught it:** AS-003 (MFA fatigue) would have fired within the first 10 minutes. 47 denied MFA prompts from a single IP against a single user is an unmistakable pattern. If the SOC had revoked the contractor's session immediately, the attack would have stopped at the front door.

### Midnight Blizzard / APT29 (January 2024) — AS-002, AS-004

APT29 (also known as Midnight Blizzard, Cozy Bear, or Nobelium) is the Russian Foreign Intelligence Service's (SVR) cyber unit. In late November 2023, they password-sprayed a legacy non-production Microsoft tenant that did not have MFA enabled.

Once they had access to the legacy tenant, they:

1. Found an OAuth application with elevated permissions
2. Created additional OAuth applications
3. Granted those applications `full_access_as_app` to Microsoft Exchange Online
4. Used that access to read email from senior Microsoft leadership and cybersecurity staff

This was disclosed publicly in January 2024. Microsoft's own production corporate email was being read by a foreign intelligence service for approximately two months.

**What detection would have caught it:** AS-004 (privileged role assignment) would have flagged the OAuth application being granted elevated privileges. The combination of a new application creation + privileged role assignment + access from an unusual tenant is exactly the pattern this rule is built to detect. AS-002 (impossible travel) could have flagged the sign-in activity from the compromised legacy tenant if the legitimate owner was also signing in from a different location.

### Code Spaces (June 2014) — AS-005

Code Spaces was a code-hosting and project-management SaaS company. An attacker gained access to their AWS management console and demanded ransom. When the company tried to regain control by changing passwords, the attacker (who still had active sessions) retaliated by systematically deleting everything:

- Every EBS snapshot
- Every AMI (machine image)
- Every S3 bucket
- All EC2 instances

Within 12 hours, Code Spaces had no infrastructure, no backups, and no customer data. The company shut down permanently.

**What detection would have caught it:** AS-005 (mass resource deletion) would have fired within the first 5 minutes of the deletion spree. 142 delete operations from a single caller in 5 minutes is unmistakable. In a real SOC workflow, this would trigger an automated response: disable the caller account immediately, notify the on-call team, and start the backup verification process. Even catching it 2 minutes into the destruction could save most of the infrastructure.

---

## 5. Severity Scoring — How It Works

The pipeline doesn't just fire alerts — it scores them. Understanding the scoring model matters because interviewers will ask "how do you prioritize alerts when you have 500 a day?"

**The severity ladder:**

```
Informational → Low → Medium → High → Critical
```

**Base severity** is set per rule. A brute-force attempt starts at Medium because failed logins are common and most are just users mistyping passwords. A mass deletion starts at Critical because there's no benign explanation for 10+ resource deletes in 5 minutes.

**Volume bump:** If a rule has a `volume_field` (like `FailureCount`) and a `volume_bump_threshold` (like 50), and the row's value exceeds that threshold, severity goes up one level. This is how the same rule treats 11 failed logins (Medium) differently from 200 failed logins (High). The threshold is in the rule YAML, not hardcoded — you could tune it per environment.

**Privileged entity bump:** If any entity in the row matches a privileged-account indicator (substrings like `admin`, `svc`, `sysadmin`, `root`, `global`, `privileged`), severity goes up one level. A brute-force against `marketing@contoso.com` is Medium. The exact same pattern against `john.admin@contoso.com` is High, because compromising an admin account is a fundamentally different risk.

**Bumps stack.** The brute-force sample for `john.admin` has 73 failures (above the 50 threshold) AND matches the `admin` indicator: Medium + 1 (volume) + 1 (privileged) = Critical. The incident ticket records both the base severity and the final severity so the analyst can see the reasoning.

---

## 6. How to Talk About This Project in an Interview

When an interviewer asks "tell me about a project you've worked on," this is one of your three answers. Here's how to structure it.

**The elevator pitch (30 seconds):**

"I built a Python pipeline that runs custom KQL detection rules against Azure Sentinel. It loads YAML-defined rules, executes them against a Log Analytics workspace, scores each match for severity based on volume and whether the target is a privileged account, and generates structured incident tickets. It ships with five rules covering brute-force sign-ins, impossible travel, MFA fatigue, privileged role assignment, and mass resource deletion — each one modeled after a real breach."

**Common follow-up questions and how to answer them:**

**"Walk me through how one of the detection rules works."**

Pick the brute-force rule (AS-001) because it's the easiest to explain. Walk through the KQL line by line: start with the SigninLogs table, filter to failures, aggregate by user and IP over a time window, set a threshold. Mention that the severity scoring bumps it from Medium to High if the target is an admin account, and from High to Critical if the volume is extreme. Reference Lapsus$ 2022 as the real-world basis.

**"Why did you use YAML for the rules instead of just writing Python?"**

"Detection rules should be data, not code. Sentinel itself ships rule templates as YAML. Keeping the rules declarative means they can be reviewed by non-engineers on the SOC team, version-controlled separately from the engine, and potentially exported into actual Sentinel Analytics Rules. The Python engine that executes them doesn't change when you add a new detection."

**"How would you extend this for production?"**

"Three things. First, I'd schedule it with a cron job or Azure Function so it runs every 15 minutes instead of manually. Second, I'd pipe the incident output into a ticketing system like ServiceNow or Jira so analysts get assigned automatically. Third, I'd add a SOAR integration — for Critical incidents like mass deletion, the pipeline should auto-disable the caller account via the Azure AD API, not just write a JSON file and wait for a human."

**"Why dry-run mode?"**

"I wanted the project to be fully runnable without an Azure subscription so it can be demonstrated in an interview or cloned by anyone. The dry-run reads sample data that has the exact same shape as what the live query returns, so the pipeline code doesn't branch — same scoring, same incident structure, same output. Flipping to live is one config change."

**"What's the difference between a tactic and a technique in MITRE ATT&CK?"**

"A tactic is the attacker's goal — like Initial Access or Privilege Escalation. A technique is the specific method — like Brute Force (T1110) or Account Manipulation (T1098). One technique can serve multiple tactics. I tag every rule with both so that when an analyst opens an incident, they immediately know where in the attack chain they are and what's likely coming next."

---

## 7. Setting Up a Real Azure Sentinel Workspace

You don't need to do this right now — the project works fully in dry-run mode. But when you're studying for AZ-500 or want to run the pipeline against real data, here's the high-level process.

**What you need:**

- An Azure subscription (the free tier works for testing)
- A resource group to hold everything
- A Log Analytics workspace
- Azure Sentinel enabled on that workspace
- At least one data connector turned on

**Steps (high level):**

1. Sign into the Azure portal at portal.azure.com
2. Create a resource group (e.g. `rg-sentinel-lab`)
3. Create a Log Analytics workspace inside that resource group
4. Go to Microsoft Sentinel in the portal and add it to your workspace
5. Go to Data Connectors and enable "Azure Active Directory" — this turns on SigninLogs and AuditLogs
6. Enable "Azure Activity" connector — this turns on the AzureActivity table
7. Wait 15-30 minutes for initial data to flow in
8. Copy your workspace ID from the Log Analytics workspace overview page
9. Paste it into `config.yaml`, set `dry_run: false`, run `az login`, then `python3 pipeline.py`

The free tier gives you 5 GB/day of log ingestion and 90 days of retention. That's more than enough for a lab.

**AZ-500 connection:** The exam's "Manage security operations" domain (25-30% of the exam) covers exactly this: configuring data connectors, writing analytics rules, managing incidents, and setting up automated responses. Everything you're studying in this project maps directly to that domain.
