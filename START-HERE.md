<!-- Derek | 2026 -->
<!-- START-HERE.md -->

# Project 1 — Azure Sentinel Alert Pipeline

Hey Derek, welcome to your first project. This one is fully built — you're not writing code here, you're studying it, running it, and learning how to explain it. Read this whole page before doing anything.

---

## What This Is

This is a Python pipeline that runs custom KQL detection rules against an Azure Sentinel (Log Analytics) workspace. It ingests log data, executes detection queries, scores each match for severity, and generates structured incident tickets — the same workflow a real SOC team uses, just automated and version-controlled.

I built the entire pipeline and 5 detection rules. Your job is to **understand every piece of it well enough to explain it in an interview**, run it on your machine, fill in the "What I Learned" section in the README, and push it to your own GitHub.

---

## What's In This Repo

| File | What It Is | Goes on YOUR GitHub? |
|------|-----------|---------------------|
| `START-HERE.md` | This file. Instructions for you. | **No** — delete this before pushing to your GitHub |
| `STUDY-GUIDE.md` | Deep-dive study material on Sentinel, KQL, MITRE, and the real breaches | **No** — delete this too |
| `README.md` | Project README with output examples and rule reference | **Yes** |
| `pipeline.py` | Main entry point — orchestrates everything | **Yes** |
| `detections.py` | Rule loader and severity scoring engine | **Yes** |
| `config.yaml` | Pipeline configuration (dry-run flag, workspace ids) | **Yes** |
| `requirements.txt` | Python dependencies | **Yes** |
| `.gitignore` | Keeps generated files out of git | **Yes** |
| `rules/*.yaml` | 5 detection rules with real KQL queries | **Yes** |
| `samples/*.json` | Canned query results for dry-run mode | **Yes** |

---

## Step-by-Step: What to Do

### Step 0: SSH setup

If you've already set up SSH keys for GitHub, skip to Step 1.

If you haven't, do this once and you'll never have to again:

**Generate a key:**

```bash
ssh-keygen -t ed25519 -C "your-email@example.com"
```

Hit enter for the default file location, set a passphrase if you want (or hit enter twice for no passphrase).

**Start the SSH agent and add your key:**

```bash
eval "$(ssh-agent -s)"
ssh-add ~/.ssh/id_ed25519
```

**Copy the public key:**

```bash
cat ~/.ssh/id_ed25519.pub
```

Copy everything that gets printed.

**Add it to GitHub:**

Go to [github.com/settings/keys](https://github.com/settings/keys), click "New SSH key", paste the key, give it a title like "laptop", and save.

**Test the connection:**

```bash
ssh -T git@github.com
```

You should see "Hi [your-username]! You've successfully authenticated."

### Step 1: Clone this repo

```bash
git clone git@github.com:CarterPerez-dev/azure-sentinel-alert-pipeline.git
cd azure-sentinel-alert-pipeline
```

### Step 2: Install dependencies

```bash
pip install -r requirements.txt
```

You only need 3 packages: `pyyaml` for reading the rule files, plus `azure-identity` and `azure-monitor-query` for when you're ready to connect to a real workspace. The pipeline runs fine in dry-run mode with just `pyyaml`, but install all three now so you're ready.

### Step 3: Run the pipeline

```bash
python3 pipeline.py
```

This runs in dry-run mode by default — it reads canned sample data from `samples/` instead of hitting a real Azure workspace. No credentials needed, no Azure cost.

You should see 5 rules fire, 10 incidents generated, and a summary like:

```
  SUMMARY BY SEVERITY
------------------------------------------------------------------------
    Critical: 5
    High: 4
    Medium: 1
```

Look at the full output. Every incident shows the rule that fired, the key entities (user account, IP address, location), and whether severity got bumped up from its base level. The incidents are also written as JSON files under `incidents/` — open one and look at its structure.

### Step 4: Study the code

Go through the code in this order. Each file builds on the one before it.

**Start with `config.yaml`:**

This is the simplest file. It controls dry-run vs live mode and holds the workspace connection details. Right now `dry_run` is `true` and the workspace ids are placeholders.

**Then `detections.py`:**

This is the rule engine. Read through it and understand:

- How `load_rules()` discovers every `.yaml` file in `rules/` and turns it into a `Rule` object
- What fields the `Rule` class exposes (id, name, query, entity_fields, severity config)
- How `score_severity()` starts at the rule's base severity and bumps it up based on volume and privileged-entity indicators
- What `SEVERITY_LADDER` and `PRIVILEGED_ACCOUNT_INDICATORS` do

**Then `pipeline.py`:**

This is the orchestrator. Read through `main()` first to see the full flow, then read each function it calls:

- `load_config()` — reads config.yaml
- `execute_rule()` — decides dry-run vs live, gets rows, scores severity, builds incidents
- `query_logs_dry_run()` — loads sample JSON matching the rule filename
- `query_logs_live()` — this is what runs when you connect to a real workspace (uses the Azure SDK)
- `build_incident()` — creates the structured incident ticket from a rule + row + severity
- `write_incidents()` — saves JSON files under `incidents/<timestamp>/`
- `print_summary()` — the terminal output

**Then each rule in `rules/`:**

Open every `.yaml` file. For each one, understand:

- What table the KQL queries (`SigninLogs`, `AuditLogs`, or `AzureActivity`)
- What the query is looking for and why the thresholds are set where they are
- What the `entity_fields` extract from each row
- What the real-world reference is about — read `STUDY-GUIDE.md` for the full breakdown of each breach
- What the recommended actions are and why each one matters

### Step 5: Read the Study Guide

Open `STUDY-GUIDE.md` and work through it. It covers:

- What Azure Sentinel is and how it fits in the Azure security stack
- How KQL works, with line-by-line walkthroughs of 2 of the detection queries
- The MITRE ATT&CK framework and why tagging detections with tactics and techniques matters
- Deep breakdowns of every real-world breach referenced in the rules
- How to talk about this project in a job interview

This is study material — go through it before your next call.

### Step 6: Fill in "What I Learned"

Open `README.md` and scroll to the bottom. There's a "What I Learned" section with a comment block telling you what to write. Replace the comment with 4-6 sentences in your own words. Good things to cover:

- How Azure Sentinel sits on top of Log Analytics / Azure Monitor
- What KQL is and how it differs from SQL
- One real breach from the rule references that stuck with you
- Why MITRE ATT&CK tactics matter for tagging detections
- How you'd extend this for a company you're targeting

This is what makes the project yours. Anyone can clone a repo — the "What I Learned" section is proof you actually studied it.

### Step 7: Create YOUR repo on GitHub

Go to [github.com/new](https://github.com/new) and create a new repository:

- **Name:** `azure-sentinel-alert-pipeline`
- **Description:** `Python pipeline that runs KQL detection rules against Azure Sentinel, scores matches for severity, and generates incident tickets`
- **Visibility:** Public
- **Do NOT** check "Add a README" or "Add .gitignore" — you already have both

### Step 8: Copy project files to a new folder

```bash
cd ~
mkdir azure-sentinel-alert-pipeline
cd azure-sentinel-alert-pipeline
```

Copy only the files that go on your public GitHub:

```bash
cp ~/azure-sentinel-alert-pipeline/.gitignore .
cp ~/azure-sentinel-alert-pipeline/README.md .
cp ~/azure-sentinel-alert-pipeline/pipeline.py .
cp ~/azure-sentinel-alert-pipeline/detections.py .
cp ~/azure-sentinel-alert-pipeline/config.yaml .
cp ~/azure-sentinel-alert-pipeline/requirements.txt .
cp -r ~/azure-sentinel-alert-pipeline/rules .
cp -r ~/azure-sentinel-alert-pipeline/samples .
```

No `START-HERE.md`, no `STUDY-GUIDE.md`. Those stay off your public GitHub.

### Step 9: Initialize git and push

Replace `YOUR-GITHUB-USERNAME` with your actual GitHub username:

```bash
git init
git add .
git commit -m "azure sentinel alert pipeline"
git branch -M main
git remote add origin git@github.com:YOUR-GITHUB-USERNAME/azure-sentinel-alert-pipeline.git
git push -u origin main
```

### Step 10: Verify it looks right

Go to `https://github.com/YOUR-GITHUB-USERNAME/azure-sentinel-alert-pipeline` in your browser. You should see:

- Your README rendering with the detection rules table, sample output, and severity scoring explanation
- `pipeline.py` and `detections.py` in the file list
- The `rules/` folder with 5 YAML files
- The `samples/` folder with 5 JSON files
- Your "What I Learned" section filled in at the bottom of the README
- **NO** `START-HERE.md` or `STUDY-GUIDE.md`

---

## What's Next

Once you have this on your GitHub and you've studied the material:

- **On our next call** we'll go through the detection rules together and I'll quiz you on how you'd explain them
- **Project 2** will be a half-built template in this same space — I'll give you the skeleton and you'll finish it
- **When you're studying for AZ-500** the Azure Sentinel concepts from this project map directly to the security monitoring objectives on that exam

---

## Questions?

Message me anytime. Don't wait for the next call if you're stuck on something.
