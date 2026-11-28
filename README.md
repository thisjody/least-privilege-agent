# least-privilege-agent

Your IAM admin can't approve 10,000 suggestions. This is an agent that proposes taking away access nobody uses, and a small system around it that decides what's safe to remove without asking and what needs a person.

- **Grouped.** Proposals come grouped by class: one app, one permission set, one reason (unused, account off, contractor ended).
- **Replayed.** Each class is replayed against a year of history: *"5 of 14,089 past cases would have broken."* A past case is one grant at one past monthly cut where the same rule would have removed it; it "broke" if the person used the app again within 30 days. Fewer than 10 past cases is never enough to go automatically.
- **Routed.**
  - A class goes automatically only if its permission set's template allows it, it isn't high-risk, its break rate is inside the template's limit, and there are enough past cases to trust.
  - Everything else is one card for that permission set's approver, riskiest first.
- **The agent can't change anything.** It has no tool that removes access. Every call it makes is checked against an OpenFGA policy for a named person, and it fails closed.
- **Everything is on the record.** Every call, decision, approval, change and undo is a signed, hash-chained record that anyone can check offline with the public key. Undo is one click.
  - **The drift guard:** undoing an automatic class turns that template's automatic removal off.

## Run the demo (about 2 minutes, no accounts needed)

```
uv sync --extra web
scripts/demo.sh            # seeds the org, proposes, decides, applies, checks the record, starts the dashboard
```

The org it seeds is synthetic, at the scale of a mid-size company: 4,490 people and 12,068 grants. It has a year of usage, plus the mess real orgs have:
- contractors whose accounts were turned off;
- seasonal access (tax prep, used one quarter a year);
- break-glass admin accounts;
- quarterly service jobs;
- people who left.

What one run looks like (today = 2026-11-26, seed 7):
- **Proposed:** 9,721 grants in 13 classes. The agent's own permission set leaves out netsuite, so its one call there was refused and recorded.
- **Automatic:** 9 classes. Each is applied up to its permission set's daily cap (500); the rest wait for tomorrow.
- **Cards:** 4, across high, medium and low risk. Two of them stand out:
  - Seasonal tax-prep access: *"144 of 499 past cases would have broken (28.9%)"*. The replay is what keeps it from going automatically.
  - Quarterly service jobs: *"5 of 5 past cases would have broken"*.

Then, in the dashboard (http://127.0.0.1:8000):
1. Approve a card, or approve all but the accounts you uncheck.
2. Undo an automatic class. Everything comes back, and that template stops going automatically.
3. Open **Record** and see the check line.

To check a record offline:
```
lpa export record.jsonl
lpa verify record.jsonl record.jsonl.pub.pem
```

A signature proves who wrote the record, not that the key holder didn't rewrite it and sign it again. So `lpa anchor <dir or gs://bucket/prefix>` (run it on a schedule) writes the latest record id where the key holder can add but not change or delete: a bucket owned by whoever checks the record, with the writer given only create and read. Then `lpa verify ... --anchors <downloaded anchors>` also fails if any anchored record changed or the record got shorter.

## Parts

| | |
|---|---|
| `policy/` | One OpenFGA model for people's app access and the agent's tool access. The agent's permissions are one more permission set. |
| `gateway/` | `gate_call()` checks (person, agent, tool, app) and writes the record before answering; any error is a no. `hooks.py` serves it to **Arcade Contextual Access** (`/access`, `/pre`, `/post`), so the same check runs when the tools are called through Arcade. |
| `agent/` | A Claude Agent SDK agent with four tools written with arcade-mcp: `list_grants`, `usage_summary`, `list_groups`, `propose_cut`. There is no apply tool. |
| `decide.py` | Grouping, severity, the replay and routing. |
| `apply.py` | Applies and undoes one grant at a time by record id. The record is written before the change and after it, so a crash at any point is finished by `lpa reconcile`, never applied twice. |
| `web/` | The dashboard, server-rendered. Sign-in is Okta (OIDC). |
| `adapters/` | Okta (Management API) and a local fake org with fault injection. |
| `importers/cloudtrail.py` | Loads a real org's activity from CloudTrail logs, as a second source beside the synthetic one. |

Storage is SQLite by default; set `LPA_DB` to a Postgres URL for Postgres.

## Against a real Okta org and Arcade

- **Okta:** set `OKTA_ORG_URL`, `OKTA_API_TOKEN` and `OKTA_APPS`, then pass `--org okta` to `auto`, `reconcile` and `serve`.
- **Approvers:** a template's approver is one person's Okta login, or `group:<name>` for anyone in that Okta group. The group comes from the ID token's `groups` claim, so give the dashboard's Okta app a groups claim filter that includes it. Removing an app assignment in Okta can deprovision the account in the downstream app, and an undo can't bring that account's data back.
- **Arcade:** run `lpa hooks` behind HTTPS with `LPA_HOOK_TOKEN`. In the Arcade dashboard, under Contextual Access, create a webhook extension pointing at it, with Bearer auth and every hook set to **Fail closed**.
- **The agent:** `lpa propose --agent`, with `ANTHROPIC_API_KEY` set.

## What's guaranteed, and how it's checked

1. **Authority.** No access changes unless:
   - its class cleared its template on the evidence shown; or
   - the named approver said yes to that exact evidence. A card that changed since it was opened is refused.

   Each change has one record, and undo restores exactly.
2. **The agent's calls.** The agent never completes a call the policy didn't allow for the named person. Policy errors, timeouts and a record that can't be written are all a no.
3. **The record.** The record verifies. A crash anywhere in apply or undo never applies twice and never loses a record.

Each guarantee is a property test (`tests/test_invariants_*.py`), run against fakes that are shown to fail when the code under test is broken. The policy fake is checked case for case against a real OpenFGA server. `VERIFICATION.md` lists what ran, on which commit, and what isn't covered.
