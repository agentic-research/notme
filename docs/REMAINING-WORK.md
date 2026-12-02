# Remaining work, in order

**Updated:** 2026-11-04 · **Open beads:** 43 in notme (`rsry status --json` →
`repos.notme.open`) · **Tracked as:** rsry decade `notme-zero`, one thread per
stage. Where an order is a real gate, it is also a bead dependency (`A`
depends on `B`).

**Status, 2026-11-04: the code side of Goal Zero is done.** Every remaining
release blocker is an operator action: a P0 bead owned by `operator`, listed
in order under the epic **notme-5e70d1**. The rest of what's open is either
blocked on another repo, or after-release work under notme-a93d47.

The goal is zero open beads, or as close to it as the world allows. Any bead
that can't be finished stays **open**, with the reason written on it, and is
listed under [What may not close](#what-may-not-close). It is never closed
to make the count look better.

## How "done" is proven

Each stage proves its beads the same way. That is what makes the whole thing
feel finished rather than merely argued.

| Stage | A bead closes when |
|---|---|
| 1. Release | The thing is observed in **production from outside**: a live endpoint, a published artifact, a verifier run. The command and its output go on the bead. An owner action counts when its result is observable, not when it is said to be done. |
| 2. Hardening | A test that **reproduces the defect fails first** (red), the fix makes it pass, and one mutation of the fix makes it fail again. `task worker:check` is green. A docs-only fix cites file:line, and `task docs:check` is green. |
| 3. Task-based | The phase's step of the mint-path proof (spec §7) is an automated test with a **negative control**. Removing the mechanism makes it fail. Cross-repo enforcement closes only when the other repo's verifier refuses. |
| 4. After release | The same standard as stages 2–3, once a bead is picked up. Until then these beads aren't promised. |

## Stage 0: in flight now

- **Done:**
  - invites and `/join` (H1), merged from `fix/h1-invites-join` after two
    security reviews. notme-2131e8 closed; notme-3dfe15 stays open for part 1
    only (the OIDC nonce, which is the owner's decision);
  - phase 2, notme-bdc850 (see stage 3);
  - the P1 proxy IPv6 fix, notme-bad2e5 (daa3ab2);
  - notme-159805 and notme-ad2a7a: the code was already fixed; the missing
    tests were added (c40a134, a37e4b2).
- **The doc-drift batch** merged 2026-11-02 (0b584d5). Ten beads closed with
  their commits. Of the two left open, notme-8fb37f (weak alarm tests) has
  since closed (c6aa57a, merged in 3293674). One stays open:
  - notme-8639dd: the "24 CVEs" stat tile still has no source.
  Security promises the code didn't keep became notme-bad2e5 (closed) and
  notme-baea8c (open).
- **Hardening batches merged 2026-11-03:** auth batch A (df2197b), DO batch B
  (47269c7), D1 (39c485a) and D2 (3a0407e), plus the test hygiene batch
  (3293674). Their beads are closed; see stage 2.

## Stage 1: the release (Goal Zero, notme-bed754)

In order. Items marked **owner** need the operator, and an agent can't do
them.

1. **Done:** notme-c0c9a2 (a bad CT pin now backlogs) and notme-b52d7c (the
   mint key and epoch race), merged in 668e52f and 17df8e2. Before step 2,
   decide the CT log's cost settings, which are on notme-1b46a8.
2. **notme-1b46a8 / notme-907299:** provision the CT log from upstream azul
   `d9402ec` (owner), fill the pin, bind `CT_LOG`, deploy. Closes when a
   production mint's SCT verifies against the live log.
3. **notme-41d0d3:** KEK-wrap the CA key. Rehearse on staging, then
   production with `scripts/kek-rehearsal.sh` (**owner**).
4. **notme-729801: done.** `task verify-release TAG=v0.3.1` passes on signet main
   against the live anchor (2026-11-03).
5. **notme-77ead7:** set dpop's npm package to disallow tokens (**owner**).
6. **notme-229dc3:** apply for the IANA PEN (**owner**, then days to weeks at
   IANA), then swap `1.3.6.1.4.1.99999` for the assigned arc. This also
   removes the shared-arc collisions.
7. **Before deploy: cost guard** (docs/audits/2026-11-03-cost-estimate.md).
   At current usage the bill is the $5/month Workers Paid base fee.
   - **rig-ed460e:** the notme.bot rate-limit ruleset was never applied (it
     isn't in tofu state), and as written it exceeds the Free plan's limits.
     notme.bot has no edge spend guard today.
   - **notme-ed6114: done (d3a0814).** Every unauthenticated path checks a
     limit before the Durable Object, and the release won't sign a stale
     anchor.
   - **Owner:** set billing alerts, around $10 and $25, since Workers Paid has
     no hard cap.
8. **The stage 2 gate:** the release tag waited on the live-path security
   fixes and the release-pipeline fixes (stage 2 groups H1 and H2). Both are
   merged. What is left of H2 is owner configuration (below). notme-cf288e
   still lists notme-3dfe15 as a dependency, and that bead stays open for the
   long-run nonce design (B), so the dependency has to be dropped or B built
   before cf288e can close.
9. **notme-34e933 (owner, P1):** turn on branch protection for `main` (PR,
   required CI, code-owner review, no force-push, admins included) and block
   force-push on `goalzero`. Neither is protected today.
10. **notme-cf288e → tag → notme-8e8836:** promote staging → canary →
   production (`task ship-prod`, **owner**), then cut the tag. The signed
   trust anchor (8e8836) closes when the release job signs it from that tag.
   **Deploy note (phase 2):** upgrade every `task-cert` checkout to 2a5dd9b
   or later before approving new machines. An older checkout mints tasks with
   no `.1.10` under a new enrollment; its own old `verify` accepts them, the
   new `task-cert verify` (and later signet and LLO) refuses them with `tier
   carries criteria; the task names none`. Nothing breaks at deploy; recovery
   is `git pull` (mint reads `tier.pem` by default, no re-enrolment).
   **Deploy note (deploy approval, notme-d6c246):** `ship-prod` now stops
   right before `worker:deploy` and asks for a passkey tap approving that
   exact commit to production (a `deploy/1`, verified offline against the root
   `task-cert enroll` pinned, then spent). It needs an enrolled machine
   (`task-cert enroll`). The FIRST production deploy of this code cannot be
   approved, because production has no `/step-up` until it lands: run it as
   `task ship-prod ALLOW_UNAPPROVED='first deploy of step-up to production'`
   (logged to `.release-evidence/overrides.log`). Every deploy after that
   taps.
   **Deploy note (binding v3):** leave `RENEWAL_BINDING_V3` off through canary
   and promote, and turn it on after 100%. Never roll back past this release
   with it on. A rollback is recoverable only within about 58 minutes; after
   that, renewing machines must re-enroll.
   **Deploy note (compat date, notme-430ad1):** the live `worker/wrangler.toml`
   is gitignored, so copy the template's change by hand before this deploy:
   set the top-level `compatibility_date = "2026-10-19"`, and check that no
   `[env.*]` block sets its own date. Do NOT add `nodejs_compat`, and remove
   it if present: the date enables it, workerd refuses to start with the
   redundant flag, and Cloudflare's docs say to omit it. Nor add
   `no_nodejs_compat`. This turns Node.js compatibility on for deployed
   staging and production for the first time. The DO test gate and
   `config.capnp` already ran with it, and the bundle is byte-identical.
   Rehearse with `task ship-staging` first, then check that the staging
   `/.well-known/ca-bundle.json` still verifies. Its signature is over cbor-x
   output, and cbor-x allocates with `Buffer` once `Buffer` exists. The
   canonical encoders already pin `tagUint8Array: false` and normalise the
   output, and the plain unit suite runs with `Buffer` present.
11. **notme-bed754** closes when 1–10 are closed.

**notme-bc4cd2** (adopt LLO's wasm) no longer waits on LLO: v0.21.0 and
v0.25.0 are published. It is implemented against v0.25.0 on branch
`feat/notme-bc4cd2-llo-wasm` (vendored `wasm/leyline_sign.wasm`, pinned in
`wasm/llo-release.json`) and closes when that merges.

## Stage 2: hardening

**H1, live-path security.** This gated the release tag. All merged.
- notme-3dfe15, **part 1 only:** `/join` has no server-issued OIDC nonce.
  The owner decided (2026-11-03): A now, a single-use jti on `/join`, as
  `/cert/gha` already has. **A is merged (8aed7ef)**, and also covers
  `/auth/oidc/login`, which had been turning replayed tokens into 24 h
  sessions. B is for the long run: a server nonce bound into
  the proof, designed so automated callers keep working (notme-e3dede, stage
  4). Parts 2 and 4/5 are merged. The bead stays open only for B.
- **Done:** notme-a2e75d, the first-user and claim marks are now bound to the
  reserving browser, as invite reservations are (2d82171, fbe268a).
- **Done:** notme-f850f2, the AUTH binding's GHA path spends the token's jti,
  enforces `GHA_ALLOWED_OWNERS` and caps the TTL as `/cert/gha` does
  (3628964, 1161b3d; merged in df2197b).
- **Open, P2:** notme-b0d10f. `/cert/gha`, `/cert` with an OIDC proof and
  `/token` still spend jtis through KV only, which is eventually consistent.
  `/join`, `/auth/oidc/login` and the binding spend in the Durable Object.

**H2, a trustworthy release pipeline and gates.** This gated the release tag.
The three beads are closed; the fixes merged in cf1c92b.
- notme-16b2d5: `worker:promote` had no gate. Fixed:
  ENV is mandatory and must be typed on the command line (a value equal to an
  exported shell variable is refused). Promote needs a fresh (24 h) pinned-verify
  record for that exact version, or a logged `ALLOW_UNVERIFIED` reason. It
  resolves the rollback target before deploying and refuses if there is none,
  and it rolls back on a failed post-promote check or an interrupt. ship-prod no
  longer claims a rollback it never did, and it verifies production whatever the
  shell exports.
- notme-325916: the canary soak sampled traffic instead of targeting the new
  version. Fixed: `worker:verify VERSION=<id>
  ENV=<env>` pins every probe with the version-override header and brackets each
  check with a pinned `/.well-known/version` (commit, plus `version_id` once the
  binding is live). It also requires `wrangler deployments status` to list the
  version as serving. A pass writes the record promote needs.
- notme-6ae724: CI had no runtime contract tests. Fixed: ci.yml `contract`
  boots the real Worker locally
  and runs `worker:verify`'s checks on every PR (DO RPC was already covered by
  the pool suite). The deployed half, `staging-smoke.yml`, runs after merges
  to `main` only (every job checks `github.ref == 'refs/heads/main'`), and is
  **skipped until the owner configures the `staging` environment** (below).
- **Owner actions for H2** (none of these can be done from the repo):
  1. GitHub, Settings, Environments, `staging`: set the deployment-branch
     policy to **`main` only. This is MANDATORY before adding the secret.** The
     token can deploy production too. Cloudflare API tokens can be scoped only to
     an account or zone, not to one Worker script (Cloudflare docs, "Create
     tokens via API": policies support User, Account and Zone resources only).
     The only real isolation is a separate Cloudflare account for staging.
     Without this policy, any branch can add a workflow that names
     `environment: staging` and read the secret.
  2. On that environment, add secret `CLOUDFLARE_STAGING_API_TOKEN`: Workers
     Scripts:Edit and Workers KV Storage:Edit, this account only, with an expiry.
     Add vars `CLOUDFLARE_ACCOUNT_ID` and `STAGING_KV_NAMESPACE_ID`, plus one
     var per staging setting: `STAGING_SITE_URL`, `STAGING_SIGNET_AUTHORITY_URL`,
     `STAGING_GHA_ALLOWED_OWNERS` (staging's own allowlist, never production's),
     `STAGING_ALLOWED_AUDIENCES`, `STAGING_RENEWAL_BINDING_V3` and `STAGING_REKOR_URL` (`https://rekor.sigstage.dev`: staging logs revocations to Sigstore's staging Rekor, never the public one). These become
     staging's vars on every merge. Until they are set, the staging smoke job
     shows as skipped.
  3. Add `[version_metadata]` / `binding = "CF_VERSION_METADATA"`, at top level
     and under `[env.staging.version_metadata]`, to the live, gitignored
     `worker/wrangler.toml`, as in the template. Until then, pinned soaks identify
     the version by commit plus the deployment listing, and promote warns.
  4. Run the first pinned soak against a real staging split:
     `task worker:canary NEW=<id> OLD=<cur> ENV=staging`, then
     `task worker:verify VERSION=<id> ENV=staging`, then
     `task worker:promote NEW=<id> ENV=staging`. `ship-prod` stays the default
     production path until this passes.
  5. Habits: type `ENV=` on every canary and promote command, and `unset` any
     exported `ENV`/`NEW`/`EXPECT`/`ALLOW_UNVERIFIED`. Evidence expires after
     24 h. To roll back to an older version, use `task worker:rollback`.
- Left open from the pipeline security review (not blocking): the gate does
  not match `site_base` (L1); a check retry after its bracket is not re-bracketed
  (L2); there is no staging `deploy-preview` and no staging `worker:rollback`, so
  owner action 4 needs one raw `wrangler versions upload --env staging` (L5); the
  override log is local only (L7). And from the re-review (N6): in
  `staging-smoke.yml` the steps before the deploy (`worker:install`,
  `dpop:build`) run dependency code in the token-holding job. They can plant
  `$GITHUB_ENV` (e.g. `NODE_OPTIONS`), `$GITHUB_PATH` or
  `node_modules/.bin/wrangler`, and the deploy step then runs those with the
  token. The fix is a separate deploy job that receives only a built artifact
  and installs nothing. Not built yet; until then, the step-level token scope
  only keeps the token out of logs and simple reads.
- The alarm epic **notme-5c2511** and notme-e992ad are closed: an open
  circuit breaker leaves no alarm pending (49d9aca). notme-5d358a stays open;
  it is trigger-based (it matters only if preview deployments are enabled).

**H3, correctness and hygiene.** Doesn't gate the tag.

Still open:
- notme-baea8c: `proxy()` lacks ADR-009's promised gates.
- notme-b35676 (P3): CT may log a precert for a tier cert that is never
  delivered (a refused re-check, a claim takeover, or the one mint retry).
- notme-d3b763 (P3): nothing produces the receipt `delegation` commitment
  key yet; the docs call it validator-only (4a3d533).
- notme-3ee3b0: the deferred dependency major-version bumps.
- notme-230b40: `activity/v1` waits on APAS 0.4 (signet-ded9d4) merging.

Closed, with the commit that fixed each (all merged into goalzero):
- notme-2098f4: `readScopes` is bounds-checked (701304b).
- notme-d06b7b: a failed mint at collect leaves the enrolment collectable
  (1d42837).
- notme-b54368: `rotate()` and cold-start key creation are atomic, and every
  mint re-checks key and epoch with one retry (e687734, 25f098e).
- notme-7aa6dd: a fresh authority's first root is cached under the real key
  id (4a7f6ac).
- From the Durable Objects audit (docs/audits/2026-11-03-durable-objects.md):
  notme-b556a4 (templates create RevocationAuthority SQLite-backed, 21ab735)
  and notme-b567c9 (constant error bodies, b511644).
- notme-7ec6fb (root-issued certs name their root's subject as issuer,
  0a77e40), notme-c0db9b (receipt `delegation` documented as validator-only,
  4a3d533), notme-32003c (AuthMethod parsed at the session boundary, and a
  session with no numeric exp is refused; a380011, 0490d2b), notme-131c8e
  (the API docs page is a template, f4b186b, f470abf), notme-32270b,
  notme-c071be, notme-73202e and notme-8fb37f (test hygiene, 3293674).
- CT: notme-a806d0 (warn 60 days before the newest shard closes, 77fa09f)
  and notme-afa9d8 (per-cert shard by notAfter, 0357c33), both merged in
  bbe2deb.

**Revocation transparency (notme-6a4f23 → notme-8befcc).** Step 1, the
signed `/.well-known/epochs.json`, is done. Step 2 is on branch
`feat/notme-8befcc-rekor-revocations` and not merged yet. With it, each
revoke-epoch is written to the public Rekor as a root-signed DSSE statement,
after the commit, and retried from the alarm while Rekor is down.
epochs.json publishes `rekorLogIndex`, and `checkRevocationsAgainstLog()`
catches a re-signed history that disagrees with the log (ADR-019 D7). It
closes on merge. What's left after it isn't in notme:
- signet has to vendor `schema/fixtures/revocationstatement-epoch1` and
  read `dsse` entries; its verifier only handles `hashedrekord` today.
- A self-hosted log on azul's `generic_log_worker` stays in stage 4.

## Stage 3: task-based certificates

What exists:
- renewable tiers and 5-minute task certs;
- subtasks and pause/resume;
- copies detected at renewal (phase 1);
- **landed: phase 2 (notme-bdc850)**, criteria in the cert (`.1.10`),
  enforced at mint and in `task-cert verify`. Commits b06b8ea, b0e9fd8,
  ad1ada8, 2a5dd9b and d9f863e, plus the review-fix commit 6db9196.
  It settles
  **notme-1a5465**: the goal hash and confinementDigest are different facts
  (spec §12, decision 4).

The rest, in order:
1. **notme-bdd7f9:** phase 3, `task-cert serve`, so workloads stop holding
   tier keys.
2. **notme-bdffc7:** phase 5. Make `llo-run/1` mintable, write `.1.7`, and
   have signet and LLO refuse on criteria. Needs LLO's agreement and the PEN
   (stage 1 step 6), plus beads in signet and LLO.
3. **notme-bdeeb5:** phase 4, `deploy/1` approved from your phone, and the
   mount lever.
4. **notme-be1ecd:** branches, counted clones under `replicas:N`.
5. **notme-be13b0:** phase 6, the path key in hardware, plus receipts.
6. **notme-bd2a72:** reshape `mintBridgeCertPair` into `/identity/lease`.
   This is decided after phase 3, which may make it unnecessary.

The order puts phase 5 before phase 4 on purpose. Until a verifier outside
notme refuses, the criteria protect nobody downstream.

## Stage 4: after the release

Epic **notme-a93d47** holds 27 beads that are real notme features or
research but not release work: the CAS-attested action release, OAuth/OIDC
provider work, WIMSE WIT+WPT, CIMD, federation, the gateway and substrate
threads, the workerd mTLS binding, cloister-facing exports, Socket scanning,
and browser `verify_head`. They aren't promised. Each gets its close
condition written when it's picked up.

## What may not close

These stay open, honestly, until the reason goes away:

| Bead | Why it may not close |
|---|---|
| notme-229dc3 | IANA's timeline, not ours. |
| notme-396aff | No longer waits on LLO (its wasm is published and vendored, notme-bc4cd2). Waits on notme: there is no browser page or Σ-head surface for it to verify yet. Plan in the bead. |
| notme-bdffc7 | Needs another project to agree a field (`.1.7`) and two other repos' verifiers to enforce. notme can only do its half. |
| notme-be13b0 | Hardware custody depends on each host having a Secure Enclave or TPM. Hosts without one stay at "detected", not "refused". |
| notme-1e067f | entire.io would have to list notme as a trusted issuer. That's outside our control. |
| notme-89eeed | An upstream workerd change (C++ in Cloudflare's runtime). We can propose it, not merge it. |
| notme-3314fb, notme-e005a8, notme-d82673 | Wait on the substrate design in another repo. |

## Follow-up work this effort created

Listed so the count doesn't creep up unnoticed:
- **Filed during the CT work (2026-10-29):** notme-c0c9a2, notme-a806d0,
  notme-afa9d8, notme-7aa6dd, notme-7ec6fb.
- **Filed during triage (2026-11-02):** notme-a93d47, a holding epic that is
  not new work. Moved to cloister: notme-32c72f → cloister-c9ab9d, and
  notme-9da488 → cloister-c9cf2d.
- **Rescoped rather than closed:** notme-3dfe15, notme-e005a8, notme-3ee3b0.
- **Closed in triage:** notme-3e6ecc, notme-5464ee, notme-ce0903,
  notme-ea76bb, notme-9087aa, and ten doc-drift beads: notme-3ef3af,
  notme-8e6863, notme-a040c1, notme-be5691, notme-c006aa, notme-c07956,
  notme-c72e03, notme-c16e0d, notme-c7819f, notme-ae3130.
- **Closed by work (2026-11-02):** notme-bad2e5, notme-159805, notme-ad2a7a,
  notme-bdc850, notme-1a5465, notme-2131e8, notme-b51777, notme-b52d7c,
  notme-c9fc8c, notme-c0c9a2, notme-729801 (the P0), notme-1629fe,
  notme-ed6114, notme-070a8f, notme-3fc74b.
- **Closed by work (2026-11-03):** notme-16b2d5, notme-325916, notme-6ae724,
  notme-a806d0, notme-afa9d8, notme-f850f2, notme-a2e75d, notme-b567c9,
  notme-b54368, notme-7aa6dd, notme-2098f4, notme-d06b7b, notme-b556a4,
  notme-131c8e, notme-32003c, notme-5c2511, notme-e992ad, notme-7ec6fb,
  notme-c0db9b, notme-8fb37f, notme-73202e, notme-32270b, notme-c071be.
- **Filed from the doc-drift batch (2026-11-02):**
  - notme-bad2e5 and notme-baea8c (proxy gaps);
  - a gen/go scope-check note, added to notme-ea5c65 rather than filed as a
    new bead;
  - notme-8fb37f, kept open (weak tests).
- **From the phase 2 final review (2026-11-02):** one new bead,
  notme-2098f4. The other deferred items became comments on beads that
  already own the area: notme-bdffc7, notme-bdeeb5, notme-070a8f,
  notme-229dc3.
- **From the invite/`/join` security reviews (2026-11-02):** one new bead,
  notme-a2e75d (first-user and claim marks not bound to the browser).
- **From the Durable Objects audit (2026-11-03):** five beads: notme-b51777,
  notme-b52d7c, notme-b54368, notme-b556a4, notme-b567c9. The Low items became
  comments on notme-070a8f and notme-5c2511. The full audit is in
  docs/audits/2026-11-03-durable-objects.md.
- **From fixing notme-b52d7c (2026-11-03):** notme-d06b7b (a stranded
  enrolment after a failed collect; pre-existing).
- **From the /join nonce decision (2026-11-03):** notme-e3dede, the long-term
  design (B), in stage 4.
- **From the pre-deploy cost estimate (2026-11-03):** rig-ed460e and
  notme-ed6114, both deploy gates. The CT-log cost decisions went on
  notme-1b46a8 as a comment.
- **From the /join single-use reviews (2026-11-03):** notme-f850f2 (the
  binding RPC spends no jti). The cross-deployment audience, a DO-only jti
  store and DPoP jti prefixing went onto notme-e3dede.
- **From merging notme-1629fe (2026-11-03):** notme-34e933 (no branch
  protection on main or goalzero; owner action, gates the tag).
- **From fixing notme-3fc74b (2026-11-03):** notme-73202e (the Durable Object
  test suite has no network guard yet).
- **From hardening batch A (2026-11-03):** notme-b0d10f (KV-only jti spends
  on `/cert/gha`, `/cert` and `/token`).
- **From the hardening-do review (2026-11-03):** notme-b35676 (CT precerts
  for certs never delivered).
- **From closing notme-c0db9b (2026-11-03):** notme-d3b763 (produce the
  receipt `delegation` key).
- **Not filed:** the signet enforcement bead already existed
  (signet-be49b9). It now has the final encoding and a testable close
  condition, and notme-bdffc7 depends on it.

Each is added here as it's filed.
