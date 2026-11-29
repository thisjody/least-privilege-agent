# Verification

What was checked, on which commit, and what isn't covered. Code commits: `7fa28b0` (live runs and the
first scan), `58f5873` (the scan fixes) and `2de6968` (fixes from reviewing those); this file and anything after it
are noted below. Everything ran on a Linux box (Python 3.13, uv), never on a laptop.

## The suite

`uv run --extra agent pytest`: **361 passed, 5 skipped** at `2de6968` (344 at `7fa28b0`). The 5 skips are the live tests, which need a
real Okta org (`-m live`); they were run on their own against one (below).

The three guarantees in the README are property tests (`tests/test_invariants_apply.py`,
`tests/test_invariants_gateway.py`, and the record checks they share). They draw random worlds, faults and
interleavings and check the invariant after every step.

## Fakes that are shown to fail

A fake only proves something if the test using it fails when the code is wrong. For each check below, the fault was
put into the code under test, the test was seen to fail, and the fault was taken out.

- **Policy (person and agent).** Org answer cached; org never asked (the I2 property goes red); a truthy non-`True`
  org answer taken as yes; org error not caught; any Okta 404 read as no; Okta ids not validated; org asked first;
  no shared time budget for OpenFGA; `user reader app` allowed back into the model; `policy-init` copying person
  access. Two of these stayed green at first; the tests were strengthened until they went red. The OpenFGA fake is
  checked case for case against a real OpenFGA v1.22.1 server (`tests/test_authz_contract.py`).
- **Okta.** Routing skips the provisioning branch; missing `features` read as off; provisioning left out of the
  evidence hash; an unread app read as off; wrong token `aud`; no early token refresh; no refresh on 401;
  redirects followed; fixed `jti`; one-hour `exp`; unusable `expires_in` accepted; failed sign-ins counted as use.
- **Sign-in history.** Failed sign-ins counted; no dedupe; cursor ignored; cursor committed before the rows; archive
  older than 90 days dropped; app id taken from any target type (green at first, then a test case added); byte-order
  mark kept; gap measured over one import; today's partial day written; one-hour overlap; no line-by-line fallback.
- **Arcade path.** Guard lets every path through; Arcade's success flag ignored; Arcade down swallowed; a refusal
  not flagged to the model; a "success" with no value accepted; a policy passed on the Arcade path ignored; proxy
  environment trusted; the timing log outside the deny path; the prompt naming no apps; the prompt naming no reasons.
- **Anchors and approvers.** Anchor check ignores a changed id; anchor overwrites an existing seq; group matched by
  substring; group approver ignores the sign-in's `groups` claim.

## Live runs

**Okta** (an Okta Integrator org, `lpa-test-*` apps and users only, OAuth service app with `private_key_jwt`, no
API token): the adapter reads apps, assignments and provisioning; removes and restores one assignment; reads real
SAML sign-ins from the System Log; and the per-call person check asks the org over OAuth.

**Arcade** (`scripts/live_arcade_check.sh 50`; Arcade calls our Contextual Access hooks and our tool server through
two Cloudflare quick tunnels; agent side in a real OpenFGA, person side from the demo org):

| Check | Result |
|---|---|
| allowed (admin, github) | allowed |
| policy says no (admin, netsuite) | refused by our `/pre` hook |
| unknown person | refused |
| hooks down | refused (fail closed) |
| hooks back | allowed |
| 50 allowed calls | 50 of 50 |

| Timing (50 calls) | p50 | p95 |
|---|---|---|
| `tools.execute`, end to end | 389 ms | 436 ms |
| our `/access` handler | 4.8 ms | 5.3 ms |
| our `/pre` handler (policy + receipt) | 12.0 ms | 12.8 ms |
| our `/post` handler | 5.0 ms | 5.5 ms |
| tunnel round trip alone | 133 ms | 304 ms |

Most of the end-to-end time is the network path (Arcade's cloud to the tunnels and back), not the checks.

**The agent** (Claude, through Arcade, acting for `admin`): 31 tool calls allowed; the 3 calls on netsuite refused
by policy and not retried; 6 classes proposed. `lpa decide` then sent 4 automatically and 2 to a card (one on the
replay, one because the app deprovisions). The record exported and verified: 340 receipts, chain intact.

## Reviews

- Independent read-only reviews of each part's diff before merge; findings fixed (see the commit messages).
- **Security scan** (claude-security 0.13.1, whole repository, medium effort, on `7fa28b0`): 55 researchers, 33
  candidates, 7 confirmed by its verifiers: 0 critical, 0 high, 1 medium, 6 low. All 7 fixed in `58f5873`, each
  with a failing test first and a fault shown to turn it red:
  - a dashboard sign-in now lasts one hour however active, then Okta is asked again (a removed approver is out
    within the hour);
  - the dashboard answers only on its own address, and dev mode only on this machine;
  - the sign-in error is logged as one safe line;
  - `/record` checks new receipts on every visit and the whole record at most once a minute, one check at a time;
  - OpenFGA requires a preshared key, and `scripts/live_openfga.sh` reuses only the server it started;
  - a stray `/callback` no longer signs anyone out;
  - the database file is created readable by its owner only.

  The fix commit was scanned again on its own (changes only, high effort): 0 findings. An independent review of
  the same commit found what the rescan didn't: the sign-out fix could still be reached in two steps (`/login`
  then `/callback`), the file-mode fix could crash or lock out a database shared by a group, and the
  once-a-minute check could stop on a clock step back. All fixed in `2de6968`, with faults shown to turn their
  tests red, except one line that the `/login` fix made unreachable (a failed callback no longer drops the user;
  no test can reach it, so it is removed, not tested).
- Blind review of the final commit: see below.
- Docs checked against a fresh clone: see below.

## Not covered

- **One agent run.** The model's choices vary between runs; the guarantees don't depend on them (every call is
  checked), but the run's numbers are one sample.
- **The live Arcade loop used the demo org for the person's side.** The person check against real Okta was run on
  its own, not inside the Arcade loop.
- **Quick tunnels.** Live hooks ran behind Cloudflare quick tunnels on one box, not a production deployment; the
  timings include them.
- **A deactivated person who is still assigned** counts as assigned. Okta's assignment, not the person's status,
  is what's read.
- **The OAuth person check** needs either Okta user ids as the user names or the `okta.users.read` scope.
- **Usage is sign-ins.** Access used without a sign-in Okta sees (API tokens, sessions older than the window) looks
  unused. The replay measures how often that has mattered in the past; it can't see what the logs never held.
- **A sign-in can outlast its revocation by up to an hour.** Okta is asked again at each sign-in, not on every
  click; a copied session cookie also stays valid until its hour is up.
- **A receipt changed after it was checked** shows on the record page at the next full check, up to a minute
  later (`lpa verify` checks everything, every time).
- **The live Arcade timings above were taken before OpenFGA required its key.** The keyed server is checked case for
  case in the contract test and was started and reused live by the script, but the 50-call timing wasn't re-run.
- **Anchors are only as independent as their bucket.** In the live check the bucket was ours; in a deployment it
  should belong to whoever checks the record.
- **Not run:** soak, load or mutation testing. No claim here depends on them (no throughput or unattended-running
  claim is made).
