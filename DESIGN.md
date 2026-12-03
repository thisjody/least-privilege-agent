# DESIGN: what exists, and the contracts between parts

## The story
An IAM admin can't approve 10,000 suggestions. An agent proposes taking away access nobody uses.
- **Grouping.** Proposals come grouped by class: (app, permission set, reason).
- **Replay.** Each class is replayed against a year of history: "0 of 340 would have broken."
- **Routing.** A class goes automatically if its permission set's template trusts it. Otherwise it becomes one card for that permission set's approver, riskiest first.
- **Limits on the agent.** The agent can only propose, and only what the rules find: it has no apply tool, and `propose_cut` writes the proposals the rules give for a class. Proposals then go through decide, so a class the agent proposes can go to automatic removal if its template allows it. Every call it makes is checked for a named person: the agent's side against OpenFGA, the person's app access against the org, live. Every call and every change is a signed receipt, and every change has an undo.

## Invariants (tests/test_invariants*.py prove these)
1. **I1, authority.** No grant changes unless:
   - its class cleared its template on the evidence shown, or
   - the named approver said yes to that exact evidence (the class's `evidence_hash`).

   Each change has exactly one `apply_done` receipt, and undo restores what was there before: for Okta, every field a client may set on an app user assignment that Okta also returns (`scope`, `profile`, `credentials.userName`); never a password (write-only in Okta, so never kept), and not the read-only `externalId`, `status`, `syncState` or dates.
2. **I2, the gateway.** The agent never completes a tool call that the policy didn't allow for the named user (OpenFGA for the agent's side, the org for the person's app access, both asked on that call). The gateway fails closed: any error means deny. No apply tool exists for the agent.
3. **I3, the record.**
   - The receipt chain verifies.
   - A crash at any point in apply or undo never applies twice and never loses a receipt. `reconcile()` finishes or rolls forward every in-flight change.

## Layout
```
src/lpa/
  models.py      nouns (frozen dataclasses)
  store.py       every shared table; SQLite default, Postgres by URL
  receipts.py    Signer, Chain.append(kind, actor, subject, data, idem, conn), verify()
  seed.py        synthetic org
  importers/cloudtrail.py  flaws.cloud CloudTrail -> users/grants/usage
  importers/okta_syslog.py Okta System Log exports + daily live read -> usage
  importers/okta_org.py    a live Okta org's app assignments + people -> users/grants
  rules.py       candidates(): the deterministic evidence behind propose_cut
  decide.py      severity, replay, route; writes classes + decide receipts
  adapters/base.py, fake.py, okta.py   remove/restore one grant
  apply.py       run_auto, approve, undo, reconcile
  policy/model.fga, policy/authz.py   OpenFGA model + Authorizer
  gateway/core.py    gate_call(): the one function every agent tool call passes
  agent/tools.py, agent/run.py   the four tools + Claude Agent SDK runner
  web/app.py, web/templates/     server-rendered dashboard
  cli.py         lpa seed | import-okta | import-okta-log | collect-okta-log | import-cloudtrail | policy-init
                     | propose | decide | auto | reconcile | template | serve | export | anchor | verify
```

## Contracts (code against these exactly)

### Receipts (exists)
- `Chain(eng, signer).append(kind, *, actor={"user":..., "agent":...}, subject=str, data=dict, idem=None, conn=None) -> dict`.
- Pass `conn=` to write the receipt in the same transaction as the state change it records.
- `kind` is one of `receipts.KINDS`.
- `idem` makes the append idempotent forever.
- Actor conventions:
  - the agent acting for a person: `{"user": <person>, "agent": "lpa-agent"}`;
  - the system: `{"user": "system", "agent": "lpa"}`;
  - an approver: `{"user": <approver>, "agent": "dashboard"}`.

### Data and decide
- `seed.seed(eng, *, seed: int = 7, today: date, n_grants: int = 12000, days: int = 365) -> dict` writes users, grants, usage and templates, and returns counts.
  - It is deterministic for a given seed.
  - It includes the real mess: contractors (some past end date), seasonal access (used one quarter a year), break-glass accounts (rarely used, admin), quarterly jobs (service accounts used every ~90 days), departed users (inactive).
  - At the defaults it yields about 9,800 candidate cuts and 13 classes. Of those, 8 are auto-eligible under the seeded templates and 5 are cards across 3 severity tiers. Numbers come from the generator, never hard-coded in the UI.
- `rules.candidates(c, *, today, app=None, permset=None, window_days=90) -> list[Proposal]` returns the deterministic evidence. Reasons are `models.REASONS`. Evidence keys include `last_used` (iso or null), `window_days`, `days_seen` (the app's usable history), `history_through` (its last day) and `user_kind`. `unused` is measured over the window ending at the app's last covered day; an app with no usable history (`rules.history` below) gets no `unused` proposal.
- `rules.history(c, app, today) -> (first, last) | str`: the unbroken run of days in `store.coverage` for that app that ends at its last covered day, if that day is at most `TAIL_LAG_DAYS` (2) before yesterday; else the reason in words. `store.coverage` holds one row per (app, day) read in full: written per watched app by the collector (its whole read span), by the archive importer (every day the files hold any event for), by the seed and by the CloudTrail importer.
- `decide.severity(grant) -> Severity`. It is driven by privilege (`admin` → HIGH, `write` → MED, `read` → LOW), and a break_glass or service user raises it one level.
- `decide.replay(c, key: ClassKey, *, today, window_days=90, horizon_days=30) -> Replay`. At each past monthly cut date the history allows, apply the same rule to the same class. n is the grants it would have cut; k is those whose user used the app within `horizon_days` after the cut. Cuts fit inside the app's own run from `rules.history` (none if it has none). `days_seen` is that run's length.
- `decide.decide(eng, chain, *, today) -> list[DecidedClass]`.
  - It groups `store.proposals` by ClassKey.
  - A class id is `app|permset|reason` (plus `#N` for a later batch), each part with `%`, `|` and `#` written `%25`, `%7C` and `%23`; a part without them is written as it is, so ids stored before stay the same. `ClassKey.parse` also reads ids the old encoding stored with a raw `|` or `#` in the role (app before the first `|`, reason after the last). Migration: none needed. A role holding `%` now gets a different id (`%` is written `%25`): its open row still matches by key, but its evidence hash changes once (a card open across the upgrade must be reopened) and the agent's `list_groups` shows no state for its old row. An old id whose role held the literal text `%25`, `%7C` or `%23`, or ended in `#<digits>`, reads differently.
  - Class severity is the max over its grants.
  - Route: `auto` iff the app does not push deprovisioning (`store.apps.provisioning`), its history reaches today (`rules.history`; else a card naming why), the template exists, `template.auto`, severity ≤ `template.ceiling`, severity != HIGH, `replay.rate <= template.threshold`, and `replay.n >= MIN_N`. Otherwise `card`. A provisioning class's row and receipt carry `provisioning: true` and the card's warning, and `provisioning` enters its `evidence_hash`.
  - It writes `store.classes` rows with `evidence_hash = sha256(canonical({key, grant_ids, replay, severity}))`, plus one `decide` receipt per class.
  - It is idempotent per (class id, evidence_hash).
- `importers/okta_syslog.py` is where Okta usage history comes from. `import_files(eng, chain, path, *, apps, today=None) -> dict` reads System Log exports (the year from the customer's archive). `collect(eng, chain, adapter, *, now=None) -> dict` reads the live log through `OktaAdapter.usage` from the day after the earliest last-covered day among the watched apps (an app with none: the oldest day Okta keeps). Both map the adapter's way (person = actor id, app = app instance id, day = the date of `published`, which Okta writes in UTC), write whole days only, and insert only rows that aren't there. The importer keeps successful `user.authentication.sso` to a watched AppInstance; the collector keeps what `OktaAdapter.usage` returns. Both write `store.coverage` for the watched apps and report, per app (`apps`), `first_day`, `last_day`, `tail_gap_days` and `complete_from`, plus `longest_gap_days` over the whole stored usage. Each run writes one `import` receipt in the same transaction as its rows; the latest collect receipt's `until` is kept as a record (`cursor`); where the collector starts comes from `store.coverage`.
- `importers/okta_org.py` is where a real Okta org's users and grants come from. `import_org(eng, chain, adapter) -> dict` reads every app user of each app in OKTA_APPS (`OktaAdapter.assignments`: direct is `okta:<app>:<user>`, through a group is `okta:<app>:<user>:group` with via GROUP) with the person behind each one embedded in the same pages (`OktaAdapter.assignments(people)`, `expand=user`, 500 a page; `OktaAdapter.people` reads on their own only a person a page left out), then writes them in one transaction with one `import` receipt. Any API error writes nothing. Re-running writes only what differs; a grant Okta no longer has is marked not present, never deleted; a grant with an apply or undo in flight is left alone; a run with no change writes no receipt. **A grant's age counts from when it was first given, and an undo doesn't reset it:** for a grant our record shows an undo put back, an Okta date within a day of that undo's receipts is the restore's own, and the stored date is kept.
- The CloudTrail importer maps into users, grants and usage: principal → user, eventSource → app, eventName → permset. It is tested on a tiny fixture.

### Apply and undo
- `adapters.base.Adapter` (Protocol):
  - `snapshot(grant: Grant) -> dict` reads the grant as it is now, in the shape `restore` takes; it changes nothing (apply reads it before each removal).
  - `remove(grant: Grant) -> dict` returns `prior`: exactly what restore needs. It is idempotent: removing an absent grant returns the same prior shape, plus `already: True`.
  - `restore(grant: Grant, prior: dict) -> None` is idempotent.
  - `exists(grant: Grant) -> bool`.
- `adapters.fake.FakeOrg(eng)` works on the `grants.present` column. It has fault hooks: `crash_before`, `crash_after` and `lose_response`. These are callables or counters that raise `Crash` at the named point. They model a lost response the way Okta does it (the change committed, the client never heard).
- `adapters.okta.OktaAdapter` removes and restores one assignment plus read assignments (direct and by group), people and System Log. `prior.app_user` is `{scope, profile, credentials: {userName}}` (upgrade note: a prior saved by an earlier version has no `credentials`; it restores with the app's user name template). Group grants are never changed: `snapshot` reports one as absent without a request; remove and restore refuse it. Live tests are marked `live` and skip unless `OKTA_ORG_URL` and a credential are set: the OAuth service app (`OKTA_SERVICE_CLIENT_ID` + `OKTA_PRIVATE_KEY`, which lpa prefers when both are set) or `OKTA_API_TOKEN`. The person-check, collector and dashboard live tests also need `OKTA_API_TOKEN` for their own setup calls (finding, unassigning or suspending a test user), and most need `OKTA_APPS` and the `scripts/okta_fixtures.py` test objects.
- `apply.run_auto(eng, chain, adapter, *, today) -> dict`. For every class with `route='auto'` and `state='pending'`, it applies up to that permission set's `daily_cap` (counted from today's `apply_intent` receipts, so a removal started but not finished counts). Anything over the cap gets a `denied` receipt and waits.
- `apply.approve(eng, chain, adapter, *, class_id, approver, evidence_hash, answer, except_ids=(), groups=(), signed_in=None) -> dict`.
  - `answer` is in `{approved, approved_except, rejected}`.
  - It refuses unless `approver == template.approver` and `evidence_hash` equals the row's current hash. A stale card is refused.
  - It writes an `approve` receipt, then applies (minus `except_ids`). `signed_in` (`{user, sub}`: who was signed in to the dashboard, and their Okta user id) goes into the approve or denied receipt's data beside the actor.
- `apply.undo(eng, chain, adapter, *, class_id, by) -> dict`. It restores every applied grant in the class from `changes.prior`. **If the class went auto, it also sets that template's `auto` to false and writes a `template_edit` receipt** (the drift guard).
- The change protocol, per grant, keyed by receipt id:
  1. In one transaction, write the `apply_intent` receipt (idem `apply:{class_id}:{grant_id}`) and the `changes` row with `done=null`, `prior`.
  2. Call `adapter.remove`.
  3. In one transaction, write `apply_done` (idem `done:{intent_id}`), set `changes.done` and set `grants.present=false`.

  Undo is symmetrical (idems `undo:{apply_done_id}` and `undone:{undo_intent_id}`).
- `apply.reconcile(eng, chain, adapter) -> dict` finds intents without a done receipt, asks `adapter.exists`, and writes the missing done receipt (or re-runs the step). It is safe to run any number of times.
- The CLI picks the adapter for `decide`, `auto`, `reconcile`, `serve` and `policy-init` with `cli._org`: `--org`, else `LPA_ORG`. Neither given: the fake org, unless `OKTA_ORG_URL` is set or the database holds `okta:` grants, which refuse. `--org fake` on a database holding `okta:` grants refuses too. The fake writes the same apply/undo receipts as a real change, so it never runs against Okta's data.

### Policy, gateway and agent
- `policy/model.fga` is one OpenFGA model (DSL) for the agent's side only: `user:<id> can_call tool:<name>` (the person lets the agent call it: the leash, which only this system records), `agent:<id> can_call tool:<name>` and `agent:<id> reader app:<name>` (the agent's own permission set). A person's own app access is never a tuple.
- `policy.authz.PersonSource` (Protocol): `may_use(user, app) -> bool`, raising on any error. `OktaPeople` asks Okta live (one GET of the app user; a login is looked up to its id first; no retries, a 2 s budget for those requests; Okta app ids only. A token fetch spends from the same budget (`OktaAdapter.auth_headers(budget)`): in a token's last five minutes one try on half the budget renews it, and a slow or failed try keeps the token held; with no usable token, one try on what is left, and a failure is a no); `StorePeople(eng)` asks the fake org (a present grant on the app). `LPA_ORG=okta|fake` picks one.
- Check order: person can_call tool, agent can_call tool, agent reader app (OpenFGA), then the person's app access (the org). The org is asked last, and only for a call that names an app.
- `policy.authz.Authorizer` (Protocol): `check(user, agent, tool, resource) -> Decision(allowed: bool, reason: str)`.
  - `OpenFGAAuthorizer(url, store_id, model_id, people=...)` makes HTTP Checks sharing one 2 s budget. Any error or timeout, on either side, returns deny.
  - `LocalAuthorizer(tuples, people=...)` evaluates the same model's relations in-process (faithful fake). A contract test runs the same cases against both, on a real `openfga` server (the pinned release, downloaded once; Linux only).
- `gateway.core.gate_call(authz, chain, *, user, agent, tool, resource, args) -> Decision` writes a `call` receipt (allowed or denied) before returning. If the receipt can't be written, it denies.
- `agent/tools.py` defines four tools: `list_grants`, `usage_summary`, `list_groups` (read only, class-level summaries), and `propose_cut(app, permset, reason)`.
  - `propose_cut` writes proposals by calling `rules.candidates` for that class and stores them, with one `propose` receipt per class (subject = class id, data = grant count + evidence summary).
  - There is NO apply tool.
- `agent/run.py` runs a Claude Agent SDK agent with those tools. Model ids come from env. The tools run in-process through `tools.call`, so each call passes `gate_call`; a refusal or failure is a tool error to the model, never a success. The test path runs the tools directly, with no model.

### Dashboard
- `web.app.create_app(eng, chain, adapter, *, today) -> Starlette`. It is server-rendered with Jinja2 and has no SPA and no JS framework.
  - **Cards**: pending card classes, riskiest first, with the replay line in plain words, sample grants, and approve / approve-except (checkboxes) / reject buttons. It posts `evidence_hash`. "Approve all" sent with a shown account unchecked is refused (the boxes start checked, and an unchecked account is meant to keep its access). Each button says what it does: "Approve: remove all N" (", including M not shown" on a sample), "Remove N checked, keep M" (only once every account is shown; the server renders it for the boxes as served, `app.js` keeps it in step, and the server counts the boxes actually sent) and "Reject: keep all N". Enter in a form submits it through its default button. Browsers can disagree on a disabled first button (the HTML spec says it blocks the submission; Chromium, as run, skips it and takes the next; Firefox and Safari not run), so the default is an enabled no-op: the first submit button in each card form is out of sight and out of the tab order and sends `answer=none`, which the server answers with "Nothing was changed" and no record. `app.js` stops it in the page and says why in a polite live region. A form sent with no answer at all is refused. "Remove N checked, keep M" is refused before apply when every account or none is checked (apply refuses the first; the second would record a rejection as an approval); it is served disabled (every box starts checked) and `app.js` enables it only while some are checked and some aren't, so without scripts it stays disabled. Each template form starts with the same no-op default (`do=none`), and a save needs `do=save` (the Save button), else 400; undo and sign-out forms hold only hidden fields and their one button.
  - **Applied**: auto and approved classes with an undo button.
  - **Templates**: edit approver, auto, threshold, ceiling and daily cap; each save writes a `template_edit` receipt. A template with `auto` says "Automatic allowed", and lists the route conditions above that still make a card (high risk or above the ceiling, break rate over the threshold, fewer than `MIN_N` past cases, history not reaching today). The apps it has present grants on that push deprovisioning (read as `decide` reads them) are named; when every one does, the badge says "Always asks".
  - **Receipts** (the Record page): the latest receipts, and the `verify` result. Each row shows the receipt's id and its `prev` (12 hex, the full value in the title), so a reader can see each entry follows the one before.
  - The header says "History: N days", or "History: N–M days" when apps differ: the shortest and longest of each app's unbroken run of fully read days that reaches today (`rules.history`, the run unused is measured on). It adds "· K apps not current" for apps (with coverage or a present grant) whose run doesn't reach today, and its title names every app's run or the reason it has none.
- Identity: `LPA_DEV_USER` for local, or Okta OIDC (authorization code + PKCE) against `OKTA_ORG_URL` with `OKTA_CLIENT_ID`/`OKTA_CLIENT_SECRET`. For a named approver, `apply.approve` gets the template's own spelling (the signed-in login matched it, ignoring case); for a group approver, the signed-in person and the groups Okta gave. Either way the receipt's `signed_in` names the signed-in user and, with Okta sign-in, their Okta user id (`sub`). Each change (answer, undo, template edit) first asks Okta about the person (`OktaAdapter.person_now`: account on, the names of groups of type `OKTA_GROUP` only, so an imported `APP_GROUP` with an approver group's name never counts; any error refuses the change), so Okta sign-in needs `--org okta`. The cookie carries a sign-in id the process keeps in memory; sign-out or a restart ends it. Changes run one at a time: a change waiting its turn makes its checks (CSRF, Okta, the card's state) when the turn comes, then runs in a worker thread, so a long approve or undo (Okta requests per grant, a rate-limit wait) never stalls other requests.
- CSRF token on every POST.
- The words are plain admin words. No "invariant" and no "receipt chain" in the UI. Say "record" and "signed".

## Not in scope
- canary, snooze, escalation, denial pause;
- sub-agent delegation;
- GCP layer, Quickwit;
- CERT importer, judge, AgentDojo;
- load and soak claims.
