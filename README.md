# least-privilege-agent

Your IAM admin can't approve 10,000 suggestions. This is an agent that proposes taking away access nobody uses, and a small system around it that decides what's safe to remove without asking and what needs a person.

- **Grouped.** Proposals come grouped by class: one app, one permission set, one reason (unused, account off, contractor ended).
- **Replayed.** Each class is replayed against a year of history: *"5 of 14,089 past cases would have broken."* A past case is one grant at one past monthly cut where the same rule would have removed it; it "broke" if the person used the app again within 30 days. Fewer than 10 past cases is never enough to go automatically.
- **Routed.**
  - A class goes automatically only if its permission set's template allows it, it isn't high-risk, its break rate is inside the template's limit, and there are enough past cases to trust.
  - Everything else is one card for that permission set's approver, riskiest first.
- **The agent can only propose, and only what the rules find.** It has no tool that removes access: `propose_cut` writes the proposals the rules give for a class, and those go through the same replay and routing as any other, so under a template that allows it they can be removed automatically. Every call it makes is checked for a named person: the agent's own permissions in OpenFGA, and the person's access to the app asked of the org (Okta) live, on that same call. Any error is a no.
- **Everything is on the record.** Every call, decision, approval, change and undo is a signed, hash-chained record that anyone can check offline with the public key. On its own that proves the record is intact under the key shipped with it; anchors kept by whoever checks the record (below) also prove the key holder didn't rewrite it. Undo is one click.
  - **The drift guard:** undoing an automatic class turns that template's automatic removal off.

## Run the demo (about 2 minutes, no accounts needed)

Needs Python 3.11+ and [uv](https://docs.astral.sh/uv/) on your PATH.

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
- **Automatic:** 8 classes. Each is applied up to its permission set's daily cap (500); the rest wait for tomorrow. Applied shows 7 of them: one permission set's cap was used up by another class first, so its 8th class waits for tomorrow.
- **Cards:** 5, across high, medium and low risk. Three of them stand out:
  - Seasonal tax-prep access: *"144 of 499 past cases would have broken (28.9%)"*. The replay is what keeps it from going automatically.
  - Quarterly service jobs: *"5 of 5 past cases would have broken"*.
  - Salesforce read access: *"6 of 8,495 past cases would have broken"*, inside the limit, but Salesforce has provisioning on, so removing the assignment could delete the account there. It never goes automatically, and the card says why.

Then, in the dashboard (http://127.0.0.1:8000). There is no sign-in in the demo: it opens as `finance.lead`, the
approver of the tax-prep card, and only a permission set's approver can act on it.
1. Approve a card, or approve all but the accounts you uncheck.
2. Undo an automatic class. **Applied** names each one's approver. Stop the dashboard and reopen the same demo as
   one of them with `scripts/demo.sh --serve-as it.lead`, then undo. Everything comes back, and that template stops
   going automatically.
3. Open **Record** and see the check line. The record grows with each approve and undo, so its count is higher than step 5's.

The demo already checked its record offline (step 5, in `demo/`). To do it yourself:
```
cd demo
export LPA_DB=sqlite:///$PWD/lpa.db LPA_KEY=$PWD/lpa_key.pem
uv run --project .. lpa export record.jsonl
uv run --project .. lpa verify record.jsonl record.jsonl.pub.pem
```
(`lpa` commands read the record from `LPA_DB`, which defaults to `./lpa.db`; run them with `uv run lpa`, or activate
`.venv`.)

A signature proves who wrote the record, not that the key holder didn't rewrite it and sign it again. So `lpa anchor <dir or gs://bucket/prefix>` (run it on a schedule; for `gs://`, set `LPA_ANCHOR_TOKEN` to an access token for the writer) writes the latest record id where the key holder can add but not change or delete: a bucket owned by whoever checks the record, with the writer given only create and read. Then `lpa verify ... --anchors <downloaded anchors>` also fails if any anchored record changed or the record got shorter.

## Tests

`uv sync --extra dev --extra web --extra agent`, then `uv run pytest`. The live tests are skipped without an Okta org
(see DESIGN.md), and so are the 2 Postgres store tests that need a server, unless you add `--extra postgres` and
point them at one (see VERIFICATION.md).
`tests/test_authz_contract.py` downloads the pinned OpenFGA release (Linux, network needed) and skips offline, so
counts differ there. VERIFICATION.md gives the counts on the tested commit.

## Parts

| | |
|---|---|
| `policy/` | The agent's side in one OpenFGA model: which tools the person lets it call, and which tools and apps its own permission set covers. The person's own app access is never copied there; it is asked of the org on every call, so access the org removes is refused on the next call. |
| `gateway/` | `gate_call()` checks (person, agent, tool, app) and writes the record before answering; any error is a no. Every tool call the agent makes goes through it. |
| `agent/` | A Claude Agent SDK agent with four tools: `list_grants`, `usage_summary`, `list_groups`, `propose_cut`. There is no apply tool. |
| `decide.py` | Grouping, severity, the replay and routing. |
| `apply.py` | Applies and undoes one grant at a time by record id. The record is written before the change and after it, so a crash at any point is finished by `lpa reconcile`, never applied twice. |
| `web/` | The dashboard, server-rendered. Sign-in is Okta (OIDC). |
| `adapters/` | Okta (Management API) and a local fake org with fault injection. |
| `importers/okta_org.py` | Loads a real Okta org: each app's assignments, direct and through a group, and the people who hold them. |
| `importers/okta_syslog.py` | Loads Okta sign-in history: a year from your System Log archive, then a daily read of the live log. |
| `importers/cloudtrail.py` | Loads a real org's activity from CloudTrail logs, as a second source beside the synthetic one. |

Storage is SQLite by default (created readable by its owner only); set `LPA_DB` to a Postgres URL for Postgres
(`uv sync --extra web --extra postgres`: `uv sync` installs exactly the extras you name). The suite runs on SQLite;
on Postgres only opening and upgrading a store and importing sign-ins are tested (see VERIFICATION.md).

## Against a real Okta org

- **Okta:** set `OKTA_ORG_URL` and `OKTA_APPS` (a comma list of app ids) and a credential (below), then, in this order:
  1. `lpa import-okta` loads who is assigned to each app, directly or through a group, and who those people are.
  2. `lpa import-okta-log <archive>` once, then `lpa collect-okta-log` daily, load the sign-in history (below).
  3. `lpa template <permission set> --approver <login or group:name>` once per permission set (the app user
     profile's `role` names it), so its cards have an approver. It asks first until you add `--auto` with a `--threshold`;
     the dashboard edits it after that. A grant whose app user profile has no `privilege` attribute counts as admin,
     which is high risk and always a card, so add `privilege` (read, write or admin) to the app's profile for any
     class to go automatically.
  4. `lpa policy-init policy.tuples --org okta --user <you>` (you are an Okta user id or login), then
     `export LPA_ORG=okta LPA_TUPLES=policy.tuples` (or the `OPENFGA_*` exports from `scripts/live_openfga.sh`
     instead of `LPA_TUPLES`), then `lpa propose --as-user <you>` and `lpa decide --org okta`.
  5. `lpa auto --org okta`, `lpa serve --org okta` and `lpa reconcile --org okta` make and undo the changes.
- **Name the org.** `--org` (or `LPA_ORG`, which the gate reads too) says where changes go. Every command that takes it
  refuses to guess when `OKTA_ORG_URL` is set, and on a database `import-okta` loaded it accepts only `okta`: the
  fake org changes only the database, yet writes the same signed records, so it would record removals Okta never made.
- **What `import-okta` loads.** People and apps are keyed by Okta id, so sign-ins join to them. Run it again before
  each propose. A run that finds nothing new writes nothing. An assignment Okta no longer has is marked removed, never
  deleted. Any Okta error stops it before it writes anything. From each person it reads:
  - **kind** from the profile's `userType`: `Employee`, `Contractor`, `Service` or `Break glass`. Anything else, or
    nothing, counts as an employee. A service or break-glass account whose `userType` doesn't say so is not
    recognised, so its risk isn't raised and it is reviewed like any employee's.
  - **account off** when Okta's status is `SUSPENDED` or `DEPROVISIONED`. Every other status, `STAGED` included, is on.
  - `department`, and `managerId` (else `manager`, which is often a name) as the manager. Nothing reads the manager yet.
  - **No contract end date.** Okta has none, so a contractor counts as ended only once their account is off. A
    contractor whose end date passed but whose account is still on is proposed only if unused.
  - **When each assignment was made**: an assignment younger than 90 days is never called unused.
  - **Unused is measured on that app's own history, up to where it ends.** A grant is unused only if its app's
    sign-ins were read in full for the whole 90 days before the last day read, with no hole, and that last day is no
    more than 2 days before yesterday (the collector's normal lag). Otherwise nothing is proposed as unused for that
    app. Any other class on it (account off, contractor ended) is a card: one that says the history stops, or, when
    the history is shorter than a window plus 30 days, one with no past cases to check against. So an app nobody read yet, or a collector that stopped,
    never looks like nobody using the app.
  - **Through a group:** loaded, marked "by group", with no group named (Okta's assignment doesn't say which), and
    never proposed: unassigning the person wouldn't remove access the group gives. Take the person out of the group
    in Okta instead.
- **Okta credentials and apps.**
  - **Sign in as an OAuth service app** (preferred): an API service app with client credentials and `private_key_jwt`, granted only `okta.apps.manage`, `okta.logs.read` and `okta.users.read`, with the `APP_ADMIN` role scoped to the apps it may change. Set `OKTA_SERVICE_CLIENT_ID` and `OKTA_PRIVATE_KEY` (PEM text, or a path to it). `scripts/okta_fixtures.py --service-app` sets one up in a test org.
  - Or set `OKTA_API_TOKEN`. An API token carries every right of the admin who made it, so use it only to bootstrap.
  - **Apps with provisioning on never go automatically.** When Okta pushes changes into an app, removing the assignment can delete the account and its data there, and undo can't restore them. The adapter reads each app's provisioning features, and treats an app it can't read as on. Those classes are always a card, with that warning.
  - Usage comes from successful single sign-ons in the System Log, which Okta keeps for 90 days.
  - `scripts/okta_fixtures.py` builds a small `lpa-test-*` world in a test org; `--signins` signs some of its users in, so there is real usage to read; `--teardown` removes all of it.
- **Dashboard sign-in:** an Okta OIDC web app. Set `OKTA_ORG_URL`, `OKTA_CLIENT_ID`, `OKTA_CLIENT_SECRET`,
  `LPA_BASE_URL` (the dashboard's own address; it answers on no other host name) and `LPA_SESSION_SECRET` (32 or more
  characters), and serve with `--org okta`. A sign-in lasts an hour, then Okta is asked again. Before every change
  (an answer, an undo, a template edit) the dashboard also asks Okta whether the person's account is still on and
  which groups they are in, so someone turned off or taken out of the approver group can change nothing from then on.
  Sign-out ends the sign-in for every copy of its cookie. Sign-ins are held in the dashboard's memory, so it runs as
  one process and a restart signs everyone out.
- **Approvers:** a template's approver is one person's Okta login, or `group:<name>` for anyone in that Okta group. Before each change the person's groups are read from Okta itself, and only groups made in Okta (type `OKTA_GROUP`) count: a group imported from AD, LDAP or another app (`APP_GROUP`) never makes someone an approver, even with the same name; which cards show an answer form comes from the ID token's `groups` claim, so give the dashboard's Okta app a groups claim filter that includes the approver groups.
- **History from Okta.** The replay needs a year of sign-ins, and Okta's System Log keeps about 90 days. The year comes from your own archive: Okta log streaming or a SIEM export (S3, Splunk, Datadog) stores each System Log event as the same JSON the API returns.
  - `lpa import-okta-log <file or dir>` loads those exports (JSON lines or a JSON array, optionally `.gz`). It keeps successful sign-ins to the apps in `OKTA_APPS` and reports what it read, kept and skipped, and the longest gap. It records, for each app in `OKTA_APPS`, every day the files hold any event for as read in full (an org logs every day, so a day with no event at all was not exported). Both commands report each app's first and last day read, `tail_gap_days` (days missing between the last one and yesterday) and `complete_from` (where the unbroken run that proposals and the replay use starts; null if there is none). Re-importing the same or overlapping files adds no sign-ins twice.
  - **Upgrading a store from before per-app history:** it has no days recorded as read, so nothing is proposed as unused and every class goes to a card until each app has 90 days read. Re-import the archives once to get there at once.
  - `lpa collect-okta-log` reads the live System Log from where the app furthest behind was last read (an app new to `OKTA_APPS`, or a first run: the 90 days Okta keeps), so history keeps growing and a new app gets the 90 days. If it stops for longer than Okta keeps, the hole stays until you import the archive for those days. Run it daily, for example from cron: `15 2 * * * cd /srv/lpa && . ./okta.env && lpa collect-okta-log >> collect.log 2>&1`. Running it twice, or after a run was killed, is safe.
- **The person's side:** set `LPA_ORG=okta` (with the same Okta settings) and the gate asks Okta, on every call, whether the person is assigned to the app (directly or through a group); people are named by Okta user id or login, and apps by Okta app id. `LPA_ORG=fake` asks the local fake org; it is the default only when `OKTA_ORG_URL` is not set.
- **OpenFGA:** `scripts/live_openfga.sh` runs the pinned OpenFGA release on 127.0.0.1:8080 with a preshared key (kept in a file only its owner can read), loads the model and the tuples from `lpa policy-init`, and prints the `OPENFGA_*` exports for the `lpa` commands, including `OPENFGA_API_TOKEN_FILE`.
- **The agent:** `uv sync --extra agent`, then `lpa propose --agent`, with a Claude credential set (`ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN`, read by the Claude Agent SDK; the model is `LPA_MODEL`, default `claude-sonnet-5-5`). The tools run in the same process, and every call the model makes is checked and recorded by `gate_call` before it runs; a refusal comes back to the model as an error.

## What's guaranteed, and how it's checked

1. **Authority.** No access changes unless:
   - its class cleared its template on the evidence shown; or
   - the named approver said yes to that exact evidence. A card that changed since it was opened is refused.

   Each change has one record, and undo puts the assignment back as Okta lets a client set it: the same profile and the same user name in the app (so an overridden SAML NameID or SWA username maps to the same account). Not restored: a password set on the assignment (Okta never returns one, so none is kept), and the read-only `externalId`, status and dates, which Okta and the app's provisioning write.
2. **The agent's calls.** The agent never completes a call the policy didn't allow for the named person. Policy errors, timeouts and a record that can't be written are all a no.
3. **The record.** The record verifies. A crash anywhere in apply or undo never applies twice and never loses a record.

Each guarantee is a property test (`tests/test_invariants_*.py`), run against fakes that are shown to fail when the code under test is broken. The policy fake is checked case for case against a real OpenFGA server. They hold exactly when one process changes access at a time on SQLite: run `lpa auto --org okta`, `lpa reconcile --org okta` and the imports from one schedule. If the dashboard and a scheduled run act on the same class in the same moment, one removal can get through after an undo or a template change; it is on the record, and `reconcile` puts back an undone one. `VERIFICATION.md` lists what ran, on which commit, and where the edges are.

## License

Apache-2.0. See `LICENSE`.
