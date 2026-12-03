# Verification

What was checked, on which commit, and what isn't covered. Everything ran on a Linux box (Python 3.13, uv). Commits named here: `7fa28b0` (the live runs and the first security scan), `915fe6f` (after the scan
fixes; the blind review and the fresh-clone docs check ran on it), `99b7eb4` (after fixing what those found; a
second blind review and docs check ran on it), `0b4a45e` (the second round's fixes), `264a8c1`, which took the hosted-gateway
path out, `7ecadda`, a later fix round (the undo message, a group in the test org, the real-org path run live), and
`3dc40ca`, the next fix round merged (the live tests and five more agent runs ran on it). The latest code is
`af46ae2`, then `368f4a5` on `fix/walk` (the dashboard fixes from the owner's walk, under Reviews); the
other commits after it change only these docs and `.gitignore`.

## The suite

From a fresh clone: `uv sync --extra dev --extra web --extra agent`, then `uv run pytest`.
On `af46ae2` (this round's code, after the outside review's fixes and the review of those fixes): **414 passed,
8 skipped** with the postgres extra and a Postgres at hand (`LPA_PG_BIN`), so `tests/test_store_postgres.py` ran in
full (3 passed); **412 passed, 10 skipped** without a Postgres, where its 2 tests that need a server skip ("no
Postgres: set LPA_TEST_PG_URL or LPA_PG_BIN"). Without the postgres extra those 2 skip with "Postgres tests need the
postgres extra (psycopg)" instead (that run wasn't made on `af46ae2`); its third test checks the emitted `ALTER` and
needs neither.
On `57f6682` (before the outside review below): 399 passed, 8 skipped, with a Postgres at hand. On `3dc40ca`: 340
passed, 7 skipped. (Before the hosted-gateway path came out the suite had 391 tests: 77 tests covered only that path,
and the 2 of them that checked what the runner still does were rewritten without it.) The other skips are the live
tests (`-m live`), which need a real Okta org; they were run on their own against one (below).
`tests/test_authz_contract.py` runs a real OpenFGA server: it downloads the pinned release (v1.22.1, Linux, checked
against its sha256) once into `~/.cache/lpa-openfga`, so it needs the network the first time, and it skips if it
can't; offline, the counts differ by its tests.

The three guarantees in the README are property tests (`tests/test_invariants_apply.py`,
`tests/test_invariants_gateway.py`, and the record checks they share). They draw random worlds, faults and
interleavings and check the invariant after every step. The apply test checks, among the rest, that an undo never
makes a removal, and that every change was allowed when it was made. It runs in one thread; the case of an undo
landing while a removal is on its way to the org has its own test (the removal is recorded and then put back).

**The old intermittent failure was a timeout.** The apply property test failed twice in roughly 8 to 11
full-suite runs, with Hypothesis "inconsistent data generation" ("the second run stopped drawing earlier than the
first run"; steps `ApplyMachine()`, `teardown()`). The run that failed took 218 s against the usual ~150 s, and
only the last lines of its output were kept. In 12 full runs the test took 52 to 65 s, and the suite's limit was
120 s. With the test and three busy loops pinned to one core (`taskset -c 3`) on `31ec88e`, it failed at the 120 s
limit with that same error, those same steps, and `Failed: Timeout (>120.0s)` about 50 lines above the end.
Lowering the limit to 27 s and 41 s gave the same error, and 8 s and 13 s gave its mirror ("drew more data"), each
with the timeout further up. The mechanism is inferred from those reproductions, not from the lost log:
pytest-timeout raised inside a running example, Hypothesis counted it as a failure, and the example stopped at a
different point than another that began the same way. The test now has its own 600 s limit. Under the same squeeze
it passed (192 s, one run, on `3967339`; `5c73856` changes only its comment), and on `5c73856` it passed 12
full-suite runs in a row (318 passed, 6 skipped each). The 15 earlier clean runs predate the fix. The reproduction
needed no change to the apply code.

**Postgres** (a later fix round). `tests/test_store_postgres.py` runs against a real server when one is at hand
(`LPA_TEST_PG_URL`, or `LPA_PG_BIN` naming a directory with `initdb` and `pg_ctl`); otherwise it skips, except the
check of the emitted `ALTER`, which needs no server. Run live on Postgres 16.16 (conda-forge build, a throwaway
cluster on a Unix socket): an older store without `classes.provisioning` opens and upgrades (on `35d2d83` it fails
with `DatatypeMismatch ... DEFAULT 0`), and a sign-in import plus `candidates` work end to end. The rest of the
suite runs on SQLite only.

## Fakes that are shown to fail

A fake only proves something if the test using it fails when the code is wrong. For each check below, the fault was
put into the code under test by hand, the test was seen to fail, and the fault was taken out. These runs aren't
scripted in the repo; this list is their record.

- **Policy (person and agent).** Org answer cached; org never asked (the I2 property goes red); a truthy non-`True`
  org answer taken as yes; org error not caught; any Okta 404 read as no; Okta ids not validated; org asked first;
  no shared time budget for OpenFGA; `user reader app` allowed back into the model; `policy-init` copying person
  access; the OpenFGA key not sent; the key file's mode not checked. The OpenFGA fake is checked case for case
  against the real server.
- **Okta.** Routing skips the provisioning branch; missing `features` read as off; provisioning left out of the
  evidence hash; an unread app read as off; wrong token `aud`; no early token refresh; no refresh on 401;
  redirects followed; fixed `jti`; one-hour `exp`; unusable `expires_in` accepted; failed sign-ins counted as use.
  The person check's token (a later fix round): the old retrying fetch (a slow token endpoint held the call, then
  answered yes); a failed early renewal raised instead of keeping the token; a renewal given the whole budget; no
  minute's wait after a failed renewal; the GET not re-checking the budget after a token fetch.
- **Okta import cost** (a later fix round): the old per-person reads (3,020 requests where 8 do, on the 3,000-person test); no
  fallback for a page entry without its person; an embedded person not checked against the app user's id.
- **Okta import.** A gone assignment deleted instead of marked; an in-flight change not skipped; a run with no change
  still writing a receipt; an unchanged grant rewritten; the watched-app filter dropped; errors reading people
  swallowed; an app 404 read as nobody assigned; only the first page read; a group assignment taken as direct; a
  group grant sharing the direct grant's id; STAGED read as off; status ignored; `userType` ignored; the person's
  id not checked; `granted_on` not read; group grants proposed.
- **Sign-in history.** Failed sign-ins counted; no dedupe; cursor ignored; cursor committed before the rows; archive
  older than 90 days dropped; app id taken from any target type; byte-order mark kept; gap measured over one import;
  today's partial day written; one-hour overlap; no line-by-line fallback.
- **Per-app history** (a later fix round, `tests/test_history_coverage.py`, written first and seen red on `35d2d83`): an app
  never read judged on another app's year (all 20 proposed); a new app on a collector that already had a cursor (not
  backfilled, all 20 looked unused); a collector stopped 95 days ago (all 20 daily users proposed); unused measured
  against today rather than the history's end; a hole in an app's history not restarting the run.
- **The dashboard header and flash** (the same fix round, `tests/test_web.py`): one "History: N days" from the usage table's
  span (both per-app header tests red on `d16ac5d`: an app with 30 days and one stopped 40 days ago both read as
  365 days); the Rejected flash naming the app by `cid.split('|')[0]` (an app `pay|roll%` shown as `pay%7Croll%25`).
- **Apply.** A removal still in flight finished after its authority was gone (the property test and two unit tests
  go red); the drift guard read from the class's current route; provisioning not re-read at apply time; an undo
  settling every grant of its class; a template written without its record.
- **The agent runner.** A refusal not flagged to the model; the prompt naming no apps; the prompt naming no
  reasons. (Shown again after the Arcade path came out, on the rewritten tests.)
- **Dashboard.** No absolute sign-in lifetime; no sign-in time stored; no host check; dev mode binding beyond
  loopback; the raw callback error logged; a full record check on every visit; new receipts not checked; no full
  check after the first; the wall clock for the full check; a stray callback signing out; `/login` starting a sign-in
  over a live one; no clock-skew allowance; the database file left readable, a file someone else owns changed, a
  shared group's access stripped.
- **Second round.** A held removal finished anyway; the authority compared without its basis; approve-except counting
  accounts already removed; `lpa auto` without deciding again; an approved card ignoring provisioning turned on
  later; the replay counting group-held access; new import rows reusing the old receipt.
- **Anchors and approvers.** Anchor check ignores a changed id; anchor overwrites an existing seq; group matched by
  substring; group approver ignores the sign-in's `groups` claim.
- **Asking Okta before a change** (a later fix round). Okta's status ignored by `person_now`; only the first page
  of groups read; the change routes skipping the Okta check; Okta asked before the form's CSRF check; the Okta call
  on the event loop; the raw Okta error logged. Each turned its tests red. The sign-in id checked against nothing
  (before the fix) turned the copied-cookie test red.
- **The undo message.** A removal the undo stopped before it was made reported as still removed; an older held
  record (with the removal since landed and the org not answering) reported as restored.
- **The org a command changes, and class keys** (a later fix round). On `35d2d83` the new tests were red as written:
  `auto`, `reconcile`, `serve`, `decide` and `policy-init` ran on the fake org over a database imported from Okta,
  and a role with `|` or `#` crashed the second `decide`. Faults then put back one at a time, each turning its tests
  red: `--org fake` accepted on Okta data; no refusal with `OKTA_ORG_URL` set; no refusal with Okta data and no
  `--org`; old-encoding ids not read; `%` not escaped (caught once the property test draws escape-shaped text whole).
- **A later fix round, Okta and dashboard** (each test run on the code before its fix):
  - the user name: snapshot and restore without `credentials.userName` (the fake, like Okta, gives a re-created
    assignment the app's template name, so the overridden name comes back wrong; two tests red); a prior from
    before the fix still restores;
  - groups: `person_now` counting every group type (an `APP_GROUP` named like the approver group, and the built-in
    Everyone, counted; two tests red);
  - a change on the event loop: approve and undo run on it (a page requested meanwhile waits until the change ends;
    both cases red). The one-at-a-time test passes on the old code (the loop serialised changes) and goes red with
    the new lock taken out (three answers ran together);
  - from the review of that fix: a change waiting its turn used Okta's answer from before the wait (a person turned
    off meanwhile still changed a template), and a double-clicked answer reached apply twice (a refusal on the
    record, the wrong message). Both tests red on the first fix; the lock now covers the checks too.

## Live runs

**Okta** (an Okta Integrator org, `lpa-test-*` apps and users only, OAuth service app with `private_key_jwt`, no
API token for any `lpa` command):
- the adapter reads apps, assignments and provisioning; removes and restores one assignment; reads real SAML
  sign-ins from the System Log; and the per-call person check asks the org over OAuth;
- `lpa import-okta` loaded 7 direct assignments, 6 people and 3 apps; a second run changed and wrote nothing. A
  temporary change to one test user (made a suspended contractor, then put back) was picked up both ways;
- the whole path, end to end (on `7ecadda`): the fixtures now also assign one app to a group.
  `lpa import-okta` loaded 8 assignments (7 direct, 1 through the group) for 6 people; a second run wrote nothing.
  `collect-okta-log` read the test sign-ins; `propose` acting for `lpa-test-1` proposed 5 grants in 3 classes, and
  its 2 calls on an app that person isn't assigned in Okta were refused; the group-held grant was never proposed.
  `decide --org okta` made 3 cards (no history yet, so none could go automatically). Approving one removed that
  assignment in Okta; undo put it back with the same role and privilege; `reconcile` found nothing left to do; a
  re-import saw only the assignment's new date (since then, an undo keeps the grant's original age). The 23 receipts verify.
  Approve and undo ran through the functions the dashboard calls, not through the dashboard itself.
- the dashboard's Okta sign-in (`tests/test_web_live.py`, `-m live`): `okta_fixtures.py
  --dashboard` made the OIDC web app `lpa-test-dashboard` (code + PKCE, client secret, one redirect,
  `http://localhost:8765/callback`, under the password-only test policy). The test gives `lpa-test-1` a fresh
  password (in memory only), serves the dashboard over HTTP with uvicorn against the real org, and drives one cookie jar
  as the browser: `/cards` sent it to `/login`, `/login` to Okta's authorize endpoint; after Okta's password sign-in,
  Okta redirected to `/callback` with a code, the dashboard traded it, checked the ID token and showed `/cards` as
  `lpa-test-1@example.com`. As that approver it rejected a seeded card (one signed `approve` receipt, actor
  `lpa-test-1@example.com`). Then the user was suspended in Okta mid-session: the next change (a template edit) was
  refused with 403 and changed nothing; that refusal ended the sign-in, so a copy of the session cookie no longer
  signed in; the user was unsuspended. The run's log:
  `GET /login -> 303 to Okta's authorize endpoint` / `Okta password sign-in -> SUCCESS` /
  `redirects: …/login/sessionCookieRedirect -> …/oauth2/v1/authorize -> http://localhost:8765/callback ->
  http://localhost:8765/cards` / `signed in to the dashboard as lpa-test-1@example.com` / `answered the card as the
  signed-in approver (rejected); receipt …` / `suspended in Okta mid-session: the next change was refused (403), and the
  session's cookie no longer signs in; unsuspended again` / `record: 1 receipts verify`. 1 passed.
- **The user name, live** (`test_live_restore_keeps_an_overridden_user_name`): the test user's name
  in the test SAML app was set by hand to a non-template value, then removed and restored through the adapter; Okta
  had the same user name afterwards (`lpa-test-override-…@example.com` before and after), and the assignment was
  put back to its template name. Run by hand with the old restore body (profile only), Okta gave the re-created
  assignment the template name (`lpa-test-2@example.com`) instead: the bug was real in Okta, not only in the fake.
- **On `3dc40ca`** (a fix round merged): `okta_fixtures.py --signins` made fresh sign-ins (the same three
  user:app pairs), then every live test ran against the test org, 7 passed:
  `test_authz_people::test_live_okta_removal_counts_on_the_next_call`, `test_okta_adapter::test_live_reads`,
  `test_live_remove_and_restore_round_trip`, `test_live_signins_show_up_as_usage`, `test_okta_org::test_live_import`,
  `test_okta_syslog::test_live_collect`, `test_web_live::test_live_dashboard_sign_in_and_an_answer`.

**The agent** (Claude, in-process, acting for `admin`; agent side in a real OpenFGA with its key, person side from
the demo org), eight runs: three earlier (`7ecadda`), then five on `3dc40ca`. All eight had the same outcome: 31
tool calls allowed; the 3 calls on netsuite refused by policy and not retried; 6 classes proposed. The model flagged
one of its own proposals (warehouse service accounts with periodic use) for review, and `lpa decide` sent that one to
a card on its replay (5 of 5 past cases would have broken); of the rest, 4 went automatically and salesforce went to
a card because the app deprovisions. Each record exported and verified: 46 receipts, chain intact. In the five
runs on `3dc40ca` the 31 allowed calls were the same each time: 8 each of `list_grants`, `usage_summary` and
`list_groups`, and 7 `propose_cut`, one of them for github-admin, where the rules found no grants (so no proposal).
Only the model's summary varied: two of the five counted that empty call as a seventh proposal, and one said it
shouldn't have proposed the warehouse class rather than asking for it to be checked. All five said they left aws and
taxprep alone because their usage history ends months before today. Four gave today as 2026-12-01, the machine's
date, not the `--today` the run was given (2026-11-26): the prompt doesn't name the date, so the model takes it from
its environment. It didn't change what was proposed (the history ends in May and June either way).

**Import cost, measured on the fake** (`dfdf636`). People come embedded in the assignment pages
(`expand=user`, 500 a page; `dfdf636`), so an import is one request per 500 assignments. Against the fake with
the test org's own per-endpoint limits (50 a minute for app-user pages, 1000 for user reads): 10,000 people and
17,000 assignments over 3 apps took 34 requests and no rate-limit wait (before: 10,085 requests and 600 s of
waiting); 2,000 people took 7 (before: 2,017 and 60 s). Live on the test org the import made 4 requests, loaded the
same 8 assignments and 6 people, and the embedded people matched a per-person read field for field; with pages
forced down to 2, Okta's next links kept `expand=user` and every later page carried its people. The fake's
requests take no time, so real wall time at that size isn't measured; a page Okta sends without the person falls
back to one read for that person.

**The demo, from a fresh clone** (`915fe6f`, then again after the docs fixes): every number in the README's "What
one run looks like" matched. `scripts/demo.sh --serve-as it.lead` then undid an automatic class: all 500 grants came
back and that template switched to asking first.

## Reviews

- **Outside review of `4cc224a`** (a reviewer reading the whole tree), fixed in this round, each code change with
  a failing test first (red on `3691498`, the tests alone on `4cc224a`):
  - a missing `LPA_KEY` beside a record that already had receipts made a new key, forking the chain so `lpa verify`
    could never pass again; now refused, naming `LPA_KEY` (`tests/test_cli_setup.py`);
  - "Approve all" with boxes unchecked removed the unchecked accounts; now refused by the server, and the button says
    when it covers accounts not shown (`tests/test_web.py`);
  - `lpa propose` with no policy printed a traceback; now one line naming `LPA_TUPLES`, and the README's real-org
    steps export it;
  - the approve record named the template's approver, not who was signed in; it now carries `signed_in` (the
    signed-in user and Okta user id) beside the actor (`tests/test_apply.py`, `tests/test_oidc.py`);
  - the template form accepted a `HIGH` ceiling the CLI refuses; now refused there too;
  - `scripts/demo.sh` removed any directory it was given; it now refuses one a previous demo didn't make
    (`tests/test_demo_script.py`);
  - docs: the README's claim about the agent narrowed to what it does (it proposes what the rules find, and that can
    go automatically under a template that allows it); the Applied page's undo text matched to what undo restores;
    internal names taken out of the docs and comments; the limits below on undo for accounts that are off.

  A review of those fixes (`4cc224a..6ae188a`, five independent lenses) found three more, each fixed with a test red
  first: the new helper that names the signed-in person shadowed the sign-in check of the same name, so every card
  answer failed (`66ef1d9`; the two `signed_in` tests were red on `6ae188a`); a template stored with a `HIGH` ceiling
  showed as Low on the form, so saving another field would lower it (now shown as Medium, which acts the same,
  `b486df4`); and an account removed automatically after the card was shown, left unchecked, refused Approve all
  (`fd0e09a`). A security scan of the changes `4cc224a..a4c662e` (claude-security, scan changes, medium; verified,
  3 of 3 researchers returned) found nothing. A blind review of the same diff found nothing blocking: the new guards
  hold and old records verify (`signed_in` sits inside the signed data); its one medium, which predates this round,
  is a limit below (an account whose removal is in progress).
- **On `55c37d3`** (the code of `af46ae2`): the README from a fresh clone, on a Linux box: `uv sync --extra web`,
  `scripts/demo.sh` (every number in "What one run looks like" matched: 4,490 people, 12,068 grants, 13 classes,
  9,721 proposed, netsuite refused once, 8 automatic and 5 cards with the replay lines quoted, 2,000 applied under
  the daily caps, record ok at 4,045), then `lpa export` and `lpa verify` (ok). gitleaks over every commit: no leaks.
  A blind review of the whole tree found nothing high and no unapproved removal path; its findings are limits below
  (the replay and removals by hand, `lpa auto` and the last import, a removal made by someone else, authority from
  the database, the cookie over HTTP, the approver group spelling, `--as-user`) or doc fixes (a broken section
  reference, the command list and adapter contract in DESIGN.md).
- **Each part's diff** had an independent read-only review before merge; findings fixed (see the commit messages).
- **Security scan of the changes `27fd2bd..e321f5f`** (claude-security, scan changes, medium; verified): no findings.
  A blind review of `cab52cd..e321f5f` found nothing blocking; its three lows are limits below.
- **Security scan of `27fd2bd`** (claude-security 0.13.1, whole repository, medium; verified, 45 of 45 researchers
  returned): 5 medium, 2 low. Fixed in `57f6682`, each test red first: an answer's evidence hash written whole into a
  receipt (now refused unless hash-sized); `lpa verify` and `lpa decide` printing record and Okta text with its
  control characters (now stripped); an exported record readable by other local users (now owner-only). Limits below:
  memory under many large forms, the stated length, and the change lock held while Okta answers.
- **Blind review of `27fd2bd`** (whole tree, the candidate before this one): one high, fixed in `ecf1061` with a
  test red first: rejecting a grant as unused kept it out of every later class, so it was never proposed when its
  account was turned off (an answer now holds for its reason only, unless the grant has a removal on record: the
  review of that fix found an undone grant could be re-proposed and then never removed; fixed in `57f6682`). The apply engine's app lookup moved to the class
  key's own parser (test red first). The rest are limits below (reconcile finishing an approval, direct-plus-group
  assignments, the dashboard's "today", two messages, the cookie size) or doc fixes (the `privilege` attribute, the
  replay on apps Okta never logs, the demo's class count).
- **Blind review of `35d2d83`** (a reviewer with no context on how it was built, reading the whole tree): 11
  findings. Fixed in a later fix round, each with a failing test first: unused measured on all apps' history at once,
  so an app with none, or a collector that stopped, went automatic (now per app, and only up to where that app's
  history ends); commands defaulting to the fake org on Okta data; a `|` or `#` in a role crashing decide; Postgres
  stores failing to upgrade (now run on a real Postgres); undo dropping the app user name; approvals blocking the
  dashboard; approver groups matched by name across group types. Three are limits below (reconcile after access is
  given back, undo after a rejected re-route, the replay counting our own removals).
- **Blind review of the fix diff** (`35d2d83..8a6153d`): two defects in the dashboard, both reproduced and fixed in
  `992b87d` with tests red on the old code: the form cap refused any card answered with "Show all" past about
  2,300 accounts (the cap is now 16 MiB and the field limit sized to it; a card answer carrying 5,000 accounts' fields, over 256 KiB, is read and answered; the approve-except path itself is tested on a card of normal size), and a slow upload
  held the change lock (a change's form is now read before it queues). It found no path to an automatic removal
  without that app's history beyond the archive limit already listed.
- **Blind review of that fix** (`8a6153d..a73d66a`): the fix held (a lying or chunked length is refused by the
  server or the app; the lock still covers the Okta and card checks). Three lows, fixed in `967c25b`: a session never signed in could make a change route or sign-out read a 16 MiB form
  (a change now checks the sign-in first, and sign-out reads at most 4 KiB; both tests red on the old code); and the
  large-answer test now posts a card answer rather than a sign-out.
- **Security scan of the changes `8a6153d..ea3faa6`** (claude-security, scan changes, medium; verified): 1 medium,
  many concurrent 16 MiB forms exhausting memory. A fix (big forms parsed two at a time) was reviewed blind and
  failed: it let slow uploads hold the change lock again, and didn't bound forms under 1 MiB. It was reverted;
  the memory limit is listed below.
- **Security scan of `8a6153d`** (claude-security 0.13.1, whole repository, medium effort; verified, 39 of 39
  researchers returned): 2 medium, 2 low. The change lock held while a body was read (already fixed in `992b87d`);
  signed-out pages showing the history header, with each app and its dates (fixed in `4139ee2`, test red first); two
  limits below (the stated length, the record check).
- **Security scan** (claude-security 0.13.1, whole repository, medium effort, on `35d2d83`; verified, 44 of 44
  researchers returned): 5 findings, all low. A role with `|` or `#` crashing decide (the same as the blind review's,
  fixed); a form POST read in full before any check (fixed: no token, no read, `98f3f77`; no sign-in, no read, and sign-out over 4 KiB or a change over 16 MiB refused unread, `967c25b`);
  three limits below (dev mode on this machine, a permission set changed after approval, the OpenFGA port).
- **Security scan** (claude-security 0.13.1, whole repository, medium effort, on `7fa28b0`): 7 findings confirmed by
  its verifiers (0 critical, 0 high, 1 medium, 6 low), all fixed in `58f5873`:
  - a dashboard sign-in lasts one hour however active, then Okta is asked again;
  - the dashboard answers only on its own address, and dev mode only on this machine;
  - the sign-in error is logged as one safe line;
  - `/record` checks new receipts on every visit and the whole record at most once a minute;
  - OpenFGA requires a preshared key, and `scripts/live_openfga.sh` reuses only the server it started;
  - a stray `/callback` no longer signs anyone out;
  - the database file is created readable by its owner only.

  The fix commit, scanned again (changes only, high effort): 0 findings. An independent review of it found three
  more (the sign-out fix still reachable in two steps, the file-mode fix breaking a database shared by a group, the
  once-a-minute check stopping on a clock step back), fixed in `2de6968`.
- **Blind review of `915fe6f`** (a reviewer that had seen none of the build; it ran the suite and the demo):
  - undo, and reconcile, could make a removal that had failed earlier and then restore it. On an app with
    provisioning that could delete the account undo was meant to protect;
  - the drift guard was skipped for a class that went automatically and was later re-routed to a card;
  - provisioning was read only when a class was decided, not again before each automatic removal;
  - nothing loaded a real Okta org's assignments or people, so the real-org path had nothing to act on;
  - undoing a class part-way through quietly settled the grants it never touched;
  - claims in this file that a fresh clone couldn't back (the test command, sections that didn't exist).

  All fixed by `b8761b5`, each with a failing test first; the Okta path now has `lpa import-okta` and `lpa template`.
- **Second blind review, of `99b7eb4`** (a new reviewer): every demo number and the suite count matched again. It
  found that the first round's undo fix opened new holes, and some older ones:
  - an undo landing while a removal was on its way could leave that removal in place with no way to undo it;
  - a removal held back could later finish under the wrong authority, and push a day past its cap;
  - `lpa auto` acted on the class as decided, so a grant used again or made admin since could still go;
  - approve-except was always refused on a card that had gone automatic part-way first;
  - on SQLite the authority check ran outside the transaction that wrote the intent;
  - re-importing the same log files after a partial day wrote new rows under the old receipt;
  - an approved card was never re-checked for provisioning turned on later;
  - the replay counted group-held access the rule never proposes.

  All fixed in the following commit, each with a failing test first and a fault shown to turn it red: a held
  removal keeps its change row (so a late one is recorded and undone), finishes only under the same authority;
  `lpa auto` decides again first; and the rest as listed, except the SQLite transaction finding, which is narrowed
  below. A scan of the changes since `915fe6f` found nothing.
- **Third review, of just the second round's fixes** (`99b7eb4..8f4b95a`; its scan found nothing): taking SQLite's
  write lock for the whole of each transaction caused more than it fixed (calls were refused while Okta was
  being read; other writers failed at once), so that change was taken out and the claim narrowed instead. Its other
  findings are narrowed below, apart from one display fix (a removal still held showed on its card as already
  made). One finding was narrowed then, and is fixed since (`29c97ac`): the Okta person check's 2 s budget didn't
  cover getting a fresh OAuth token. The check now renews its token in the token's last five minutes with one try
  on half the budget, keeping the token it has if that try is slow or fails (and trying again a minute later), and
  with no usable token (idle for an hour) makes one try on what is left of the budget, with no retries: a token
  endpoint that doesn't answer is a no within the budget, not a 15 s hold. As for the rest of the check, the budget
  bounds each connect and each read, not the wall clock: a server that sends its answer a byte at a time can run
  past it, and that case isn't tested.
- **Docs against a fresh clone** (`915fe6f`, then `99b7eb4`; the second found three small mismatches, fixed): every number matched; four places a new reader would get stuck (uv
  on the PATH, the undo step's user, the offline check reading an empty record, settings never named) are fixed.
- **Taking the hosted-gateway path out.** An earlier version ran the agent's tool calls through a hosted gateway
  (Arcade); that path was taken out, which only deleted code and dependencies. It had the suite, both property tests, gitleaks and one live agent
  run; not a new scan or blind review.
- **The owner's walk of the demo dashboard as an approver (12/3)**, fixed on `fix/walk` (code `368f4a5`). Each fix
  has a failing test first in `tests/test_web.py`; the tests named "red" failed on the unfixed code and pass now,
  and the ones named "guard" passed on the old code too and hold the server behaviour that must not change:
  - **Enter approved a whole card.** On `c27c320` a card form's first submit button was "Approve all"
    (`answer=approved`), so Enter on a checkbox submitted through it: in Chromium, Enter on an account box (default
    view, and with "Show all" open) approved the whole card and removed everyone on it (the browser check below).
    The server's Approve-all guard caught it only when a box was unchecked. A first try at the fix, a disabled
    hidden first button, was wrong: Chromium skips a disabled button and took Approve anyway (a real-browser run of
    the branch's code before `6163a7e` showed it). Now the form's first submit button is enabled, out of sight (`visually-hidden`) and out of
    the tab order (`tabindex="-1"`, `aria-hidden`), and sends `answer=none`: `app.js` stops that submit in the page,
    and without scripts the server sends the page back with "Nothing was changed", recording nothing. Red:
    `test_enter_never_submits_an_answer` (both views), `test_the_default_button_changes_nothing` (both views).
    Guard: `test_a_form_sent_without_an_answer_changes_nothing`.
  - **Labels.** Separately, the owner clicked Reject on the tax-prep card meaning "reject the 3 I checked", and the
    whole card was rejected. The buttons now say what happens: "Approve: remove all N" (", including M not shown"
    on a sample), "Remove N checked, keep M" (rendered for the boxes as served, kept in step by `app.js`; the server
    counts the boxes sent) and "Reject: keep all N"; the hint and the Approve-all refusal name the buttons as they
    read. Red: `test_answer_buttons_say_what_is_removed_and_what_is_kept`,
    `test_refusal_and_hint_name_the_buttons_as_they_read`. Guard: `test_approve_except_removes_only_the_checked_accounts`.
  - **The other forms.** A template form has text fields, so on `c27c320` Enter in one saved the template through
    Save (the browser check below saved and signed a `template_edit`). Each template form now starts with the same
    no-op default (`do=none`, "Not saved. To save a template, press Save."). Red:
    `test_a_template_form_has_a_no_op_default_and_it_saves_nothing`. The undo and sign-out forms hold only hidden
    fields and their one button, so nothing but that button submits them. Guard:
    `test_undo_and_sign_out_forms_have_nothing_enter_could_submit_from`.
  - **Templates badge.** The Templates page said "Automatic on" for templates whose removals never go automatically
    in practice. It now says "Automatic allowed" and lists the conditions `decide.route` enforces that still make a
    card; a template whose apps push deprovisioning names them, and says "Always asks" when every one does. Red:
    `test_an_automatic_template_says_allowed_and_when_it_still_asks`,
    `test_a_template_whose_app_deprovisions_says_it_always_asks`, `test_a_template_with_one_deprovisioning_app_names_it`.
  - **Record.** The Record page didn't show how entries link. Each row now shows its id and the id it follows (12
    hex, the full value on hover). Red: `test_the_record_shows_each_entry_and_the_one_it_follows`.
  - **Review round 3** (a blind review of `c27c320..e6d67c5`; nothing blocking), fixed in `368f4a5`:
    - "Remove N checked, keep 0" (every box checked) was always refused by `apply.approve` (approve-except needs an
      account to keep) and the page said "the card may have changed"; "Remove 0 checked, keep N" recorded an
      approval that removed nothing. The test fake didn't model apply's rule; it does now. The dashboard refuses
      both before apply (400, naming "Approve: remove all" or "Reject: keep all", nothing recorded), and the button
      is served disabled and enabled by `app.js` only while some boxes are checked and some aren't. Red:
      `test_remove_checked_with_all_or_none_checked_is_refused` (both cases),
      `test_remove_checked_is_served_disabled_while_every_box_is_checked`.
    - A template saved on any `do` but `none`, a missing one included; it now needs `do=save` (400 otherwise; the
      tests that posted without it send it). Red: `test_a_template_save_needs_the_save_button`.
    - The read-only facts showed a stored `HIGH` ceiling as "High" while the page said Medium; they now say "Medium
      (High is never automatic)". Red: `test_read_only_facts_show_the_ceiling_that_applies`.
    - With scripts on, Enter was stopped silently; `app.js` now says why in a polite live region ("Nothing was
      answered. Press one of the buttons to answer this card." / "Not saved. Press Save to save."). Red (markup):
      `test_every_answer_and_template_form_has_a_polite_live_message`.
    - DESIGN described the default button in Chromium's terms; it now states the spec/Firefox and Chromium/WebKit
      behaviours and why the default is an enabled no-op.

  **Browser check** (12/3, headless Chromium through Playwright 1.65.2, on the lid Linux box, against fresh demos of
  `6163a7e`, then `368f4a5`, and `c27c320` cloned from a bundle; dev user `finance.lead`, the tax-prep card of 144 accounts; each
  scenario on a restored copy of the demo database, with the signed record exported and `lpa verify`'d after each):
  - `6163a7e`, JS on: Enter on an account box (default view, and "Show all"), on the select-all box (both views) and
    on the "Show all" link sent no answer and added no record. A Tab walk over all 144 boxes never reached the
    hidden button.
  - `6163a7e`, JS off: Enter on an account box (default view; "Show all" with all boxes checked; "Show all" with 3
    unchecked) posted `answer=none`, added no record, and showed "Nothing was changed".
  - `6163a7e`, template form: Enter in the threshold field (changed to 50) saved nothing, with JS on (no request)
    and off ("Not saved"); clicking Save still saved and signed one `template_edit`.
  - `6163a7e`: with "Show all", select-all unchecked and 3 boxes checked, the button read "Remove 3 checked, keep
    141"; clicking it recorded one `approve` (`approved_except`) and removed exactly those 3.
  - `368f4a5` (rerun of all the above on it, same results), plus: "Remove N checked, keep M" was disabled as served
    (JS on and off), at none checked and at all checked, and enabled at 1 checked; Enter with scripts on showed the
    live message on a card and on a template; a hand-made POST of remove-checked with every box checked, and with
    none, got 400 with the messages above and added no record.
  - `c27c320`, for comparison: Enter on an account box posted `answer=approved` and approved the whole card (116 to
    143 removals done by the export taken right after, across runs and views); Enter in a template field saved it.
  - Every export verified ("all signed, chain intact").

  Full suite on `368f4a5`, on a Linux box without a Postgres: **432 passed, 10 skipped** (412 + 20 new tests).
  **Reviews of this diff:** a claude-security scan (high effort) of `c27c320..e6d67c5`: 0 findings, but its
  researchers saw `app.js` and the templates only through the diff; the blind review of the same range read them
  in full and found nothing blocking (its findings are the round-3 fixes above, and one stated limit below). The
  round-3 fixes (`e6d67c5..368f4a5`) had one blind review: nothing blocking, every new test red with its fix
  removed; its findings are stated below under Not covered or fixed in the docs. A claude-security scan (high effort) of `e6d67c5..e6a5cbc`: 0 findings (a light pass, 18 tool calls). Not run: other browsers (Firefox, Safari), a screen reader.
  Without scripts "Remove N checked, keep M" stays disabled (its counts can't follow the boxes), so keeping some
  accounts and removing others needs scripts; "Approve: remove all" and "Reject: keep all" work without them.

- **The diff of `7ecadda`'s round** (the undo message and the fixture group) had one independent review. It found that an
  older held record could make the message say "restored" while the access was gone and the org wasn't answering;
  fixed in `7ecadda`, with a test that goes red without the fix. The round's other changes were runs, not code.
- **History:** gitleaks 8.18.4 (checksum verified) over every commit: no secrets (last on `9a4bea9`, 151 commits).
- **Whole tree after the walk fixes** (`9a4bea9`, code `368f4a5`): a blind whole-tree review found nothing that
  removes, restores or changes a template without the approver or template choosing it, and no hole in the
  dashboard or gateway; its findings in the apply, decide and import code are stated under Not covered, and its
  DESIGN finding (the daily cap counts started removals) is fixed. A fresh clone of `9a4bea9` on lid ran the
  README demo: every number matched, and export and verify passed (4045 records).

## Not covered

- The Templates page's "Always asks" (an app that deprovisions on removal) is read for display only: it counts an
  app as unknown-so-on when any present grant on it has an `okta:` id and the app was never read, across every
  permission set, while `decide` looks only at the class's own grants. So a template can say "Always asks" for a
  class that `decide` would still route automatically. `decide` is what routes; the label can be wrong, the
  routing can't.
- A card's boxes and the server's count of open accounts can differ while a removal on that card is in flight: the
  card leaves out only finished removals, the answer leaves out every started one. Then "Remove N checked, keep M"
  can be refused as "every account is checked" (or "nothing is checked") although the page showed otherwise. It
  fails safe: refused, nothing recorded. Whether a card can be pending with a removal in flight wasn't checked.
- Without scripts, "Remove N checked, keep M" stays disabled and the page doesn't say why; unchecking a box and
  pressing "Approve: remove all" is refused (400). Keeping some accounts needs scripts.
- The test fake for `apply.approve` refuses an approve-except that keeps nothing, as apply does, but doesn't write
  apply's `denied` receipt or intersect the kept ids with the class; no test depends on either today. The scripted
  parts of the page (the Enter stop, the live message, the button's count and enabled state) are tested only by
  the browser check above, not in the suite.

**What Okta can't tell us**
- Undo for an `inactive_user` or `contractor_ended` class puts back an assignment for a person whose account is
  suspended or deactivated. Whether Okta accepts that wasn't run live; if it refuses, the undo stays in flight (the
  record says so) until fixed by hand.
- A deactivated person who is still assigned counts as assigned; a contractor counts as ended only once the account
  is off (Okta has no contract end date); a service or break-glass account is recognised only by its `userType`.
- Usage is sign-ins: access used without a sign-in Okta sees (API tokens, long sessions) looks unused, and the
  replay can't tell: for an app used that way it counts no case as broken, which counts toward going automatically.
  Keep such apps' templates ask-first.
- History may end up to 2 days before yesterday and still count as reaching today (the collector's lag), so a
  sign-in in those unread days is not seen until the next collect; `lpa auto` decides again first, on what is read.
- An archive day counts as read in full if the files hold any event for it, for every app in `OKTA_APPS`. An export
  filtered to some apps or event types, or a day cut short at the archive's first or last day, is taken as complete.
  The consequence: an app whose events are missing from the export entirely reads as a year with no sign-ins, so
  every grant to it is unused, the replay shows none broken, and a template that allows it removes them
  automatically. Check that each watched app has events in the archive before `lpa auto`.
- The OAuth person check needs Okta user ids or `okta.users.read`.

**Limits by design**
- A card lists an account whose removal is already in progress (started automatically before the class became a
  card) as keepable, but unchecking it doesn't keep it: the removal finishes, and the "keeping N" message leaves it
  out. If it is the only account unchecked, approve-checked-only is refused with "Not done". Undo puts it back.
- The approve record carries the signed-in user and their Okta user id (`signed_in`); undo and template-edit records
  name the signed-in user as the actor, without the Okta user id.
- A signing key is created only for an empty record. A key file replaced by a different key isn't caught when a
  command runs, only by `lpa verify`, which then fails. Every command that opens the record needs its key, `lpa export`
  included (it writes the public key beside the record); a copy of the database without the key can't be exported.
- `scripts/demo.sh` refuses a workdir a previous demo didn't mark, including one made by a version before the
  marker; remove that directory yourself or pick another.
- "Approve all" is refused when a shown account is unchecked; that check reads the form's checkbox fields, so a
  client that posts `approved` without them approves every account on the card, as the button says.
- One process changes access at a time, on SQLite. An undo or a template switched off in the same moment as an
  automatic removal can let that one removal through; it is on the record, and `lpa reconcile --org okta` (run it on a schedule)
  puts it back. The daily cap holds for one `lpa auto` at a time.
- A removal already on its way when its person signs in again still finishes; the next decide stops the rest.
- Undo restores what Okta lets a client set on an assignment: its scope, profile and user name in the app. It
  can't restore a password set per assignment (Okta never returns one, so none is kept), nor `externalId` (the
  account's id in the app, read-only, written by provisioning or import; apps with provisioning on are always a
  card, with a warning) or the assignment's status and dates.
- Which cards show an answer form comes from the sign-in's `groups` claim, which has names only, so an imported
  group named like an approver group can show the form; the answer itself is refused, because before every change
  only groups made in Okta (`OKTA_GROUP`) count.
- The dashboard makes one change at a time (an approve, undo or template edit), off the event loop: pages keep
  loading during a long approve, and a second change waits for the first, then asks Okta and reads the card. Many
  people changing at once queue; nothing bounds the queue.
- Undo now sends the assignment's user name back to Okta. That was run live on a SAML app only; an app type that
  refuses a client-set user name would fail the restore, and the undo would stay in flight until fixed by hand.
- An import running while a change is applied can mark that grant present again until the next import.
- An approved card for an app that turned provisioning on afterwards stops, and stays approved; answering it again
  isn't built.
- A grant an undo put back keeps its original age but isn't proposed again: the undo is the answer for that grant,
  and taking it away later is a person's call in Okta. The restore is told apart by date, so an assignment someone
  else makes within a day of the undo also keeps the old date.
- After a sign-in is revoked, the person can still view pages until the hour is up; every change re-asks Okta first
  and is refused. A copied session cookie works as that person until sign-out, the hour, or a restart. Sign-ins live
  in the dashboard's memory, so it runs as one process.
- A receipt changed after it was checked shows on the record page at the next full check, up to a minute later
  (`lpa verify` checks everything, every time).
- Anchors are only as independent as their bucket; in a deployment it should belong to whoever checks the record.
- Dev mode (`LPA_DEV_USER`) has no sign-in: anyone who can reach the dashboard on this machine acts as that user.
  It answers only on loopback; it is for trying the demo, never for a real org.
- An approved card removes each grant as it is now; if a grant's permission set changed in Okta after the card was
  decided, it is still removed under that approval, without the new permission set's approver.
- Undo sends back the app user name it saved, including one Okta had derived from the app's template; whether Okta
  then treats it as set by hand (so a later template or email change no longer reaches it) wasn't checked live.
- The agent's gate takes its org from `LPA_ORG` (or `OKTA_ORG_URL`) without checking what the database holds, so
  `propose` doesn't refuse the fake org on a database of Okta grants the way the other commands do.
- A signed-in person can post a form up to 16 MiB, which costs about 140 MB of memory to parse (measured on a Linux box), and
  nothing limits how many are parsed at once, so one person sending many at once can exhaust the dashboard's memory
  (a restart signs everyone out). Bounding it in the app was tried and taken out: it let slow uploads hold up every
  change. Put a request-size and concurrency limit in a proxy in front.
- The form cap reads the stated `Content-Length`. The server in the lock file (uvicorn with h11) refuses a chunked
  body that also states a length and stops a longer body at the stated length (checked on a Linux box); another server or
  a proxy in front should do the same.
- The record page's full check runs under one lock at most once a minute; while it runs, other viewers' record
  checks wait on it, each holding a worker thread, so a signed-in viewer reloading it many times at once can stall
  other pages and changes until that check ends.
- A person assigned to an app both directly and through a group is proposed on the direct assignment; removing it
  leaves the group's access in place (the record says removed). How Okta answers that removal wasn't checked live.
- The dashboard takes "today" when it starts, so its history header doesn't notice a collector that stops while it
  runs; restart it daily. Dates for the daily cap and "today" are the machine's local date; sign-in days are UTC
  (the 2-day lag absorbs the difference).
- The dashboard says "Approved" even when some of the removals failed (reconcile retries them), and "approve checked
  only" with every box checked is refused with a "the card may have changed" message.
- The session cookie holds up to 200 group names; with a broad groups-claim filter it can pass a browser's 4 KB
  cookie limit, and sign-in loops back to Okta. Filter the claim to the approver groups.
- Every change waits its turn behind one lock, and each asks Okta about the person while it holds it, so a signed-in
  person sending many changes at once (even one who isn't an approver) slows every other change. Rate-limit at the
  proxy.
- A grant with a removal on record is never proposed again, for any reason: if an admin gives that access back by
  hand, lpa doesn't review it again (the apply engine holds one change per grant). Rarely, a grant whose removal is
  still in flight under an open class and whose account then turns off can show on a second card that can't remove it.
- `lpa propose --agent` prints the model's own summary as it comes; the other commands print record and Okta text
  without control characters.
- The agent's OpenFGA check trusts whatever answers on its configured address with the preshared key; run OpenFGA
  where only lpa can reach it (the setup script checks who holds the port once, when it starts the server).
- An approval stands until its class is done: each later `lpa reconcile` tries again any grant the approval
  didn't finish (already gone at the time, or an Okta read that failed), even if an admin has given it back or the
  person has used the app since. Decide doesn't revisit an answered class.
- Automatic removals in a class that was later switched to ask first, re-routed to a card and rejected can't be undone
  from lpa; put them back in Okta (the record lists each one).
- The replay doesn't know when a grant ended: a grant removed before a past cut (by lpa or by an admin) counts at
  that cut as a case that didn't break, so a class's break rate leans lower as removals accumulate, and many removals
  by hand can bring a class to the case count and break rate that let it go automatically.
- `lpa auto` decides again on what the last import holds, not on Okta now: a person turned back on, or a grant made
  admin, since the last `lpa import-okta` can still be removed automatically. Run `lpa import-okta` (and
  `collect-okta-log`) right before `lpa auto`.
- If an admin removes a grant between lpa's read of it and its own removal, Okta reports it already gone and the
  record shows it as lpa's removal; an undo then gives it back.
- Authority comes from the database: templates and classes are read from it when a change is made. A template
  edited through lpa is on the record; one edited in the database directly is not, and `lpa verify` can't see it.
  Whoever can write the database is trusted. That covers a class's grants too: an approval is checked against the
  class's stored evidence hash, which isn't recomputed from its grant ids, and the decide record carries a count,
  not the ids; so a grant added to an approved class in the database would be removed as approved, and
  `lpa verify` would pass. `lpa seed` (the demo) writes its templates, some automatic, with no template record.
- If a template goes automatic, then off, then automatic again on one day with a decide in between, the third
  decide matches the first's record and writes nothing new, so the class's latest decide record says card while
  it goes automatically. The template edits that caused it are on the record.
- An undo writes no record of who asked for it when nothing in the class gets restored (every removal still
  held, or the process stopping before the first restore); the restores themselves are recorded.
- A withdrawn class's id can be reused by a later class, and the old one's settled/cap/held records can then
  apply to the new one. Unlikely; not seen.
- An Okta assignment with no `created` date isn't held back by the 90-day age guard. Okta returns the date.
- The session cookie is marked secure only when `LPA_BASE_URL` starts with `https://`; serve the dashboard over
  HTTPS anywhere but loopback.
- An approver group is written `group:Name` with no space after the colon; `group: Name` never matches.
- `lpa propose --as-user` acts for whoever the operator names; the name is asserted, not signed in.

**Not yet run**
- Postgres beyond opening, upgrading and importing sign-ins: decide, apply and the dashboard run on SQLite only.
- A large real org: import cost is measured on the fake only (see Import cost above); the live test org is 6 people,
  3 apps, one group.
- Live on the org: a group approver through the ID token's `groups` claim, an approval that removes access through
  the dashboard, and an automatic removal (the test org has no history for one).
- More agent runs: eight so far, same seed and model, same outcome each time; the model isn't told the run's date
  and uses the machine's.
