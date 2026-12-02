/// <reference types="@cloudflare/vitest-plugin/types" />
/**
 * step-up-online.do.test.ts — ADR-024 D9 end to end through the real routes
 * and the real Durable Object (notme-d92ba1).
 *
 * Nothing about presence is mocked. The approver registers a passkey through
 * the real ceremony; the tier is minted by the authority for that principal;
 * the task is minted offline by the tier key; the agent's proof is a real
 * Ed25519 signature; and the approval is a real WebAuthn assertion, from a
 * software authenticator, over the challenge the authority hands out. The
 * certificate collected at the end is checked with the OFFLINE verifier a
 * third party would run (checkStepUp), not by reading the DO's row back.
 */
import { env } from "cloudflare:test";
import { X509Certificate } from "@peculiar/x509";
import { beforeAll, describe, expect, it } from "vitest";
import worker, { wimseTrustDomain } from "../worker";
import { ADMIN_SCOPES } from "./auth/admin-scopes";
import { SoftwareAuthenticator, b64u } from "./__tests__/helpers/software-authenticator";
import { certTaskScope, mintTaskCertPair, principalIdentity } from "./cert-authority";
import {
  type StepUpAction,
  checkDeploy,
  checkStepUp,
  stepUpChallenge,
  stepUpRequestSigningInput,
} from "./step-up";

const ORIGIN = "http://localhost:8788";
const RP_ID = "localhost";
const LOCAL_ENV = { SITE_URL: ORIGIN, SIGNET_AUTHORITY_URL: ORIGIN };
const authority = () => env.SIGNING_AUTHORITY.get(env.SIGNING_AUTHORITY.idFromName("default"));

function post(path: string, body: unknown, cookie?: string) {
  return worker.fetch(
    new Request(`${ORIGIN}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", ...(cookie ? { cookie } : {}) },
      body: JSON.stringify(body),
    }),
    { ...env, ...LOCAL_ENV } as never,
  );
}
function get(path: string, cookie?: string) {
  return worker.fetch(
    new Request(`${ORIGIN}${path}`, { headers: cookie ? { cookie } : {} }),
    { ...env, ...LOCAL_ENV } as never,
  );
}
const cookieOf = (res: Response) => res.headers.get("set-cookie")!.split(";")[0]!;

async function register(auth: SoftwareAuthenticator, bootstrapCode?: string, inviteToken?: string) {
  const opts = await post("/auth/passkey/register/options", { bootstrapCode, inviteToken });
  expect(opts.status, await opts.clone().text()).toBe(200);
  const { userId, options } = (await opts.json()) as { userId: string; options: { challenge: string } };
  const rsv = /__Host-notme_registration=[^;,\s]+/.exec(opts.headers.get("set-cookie") ?? "")?.[0];
  const verify = await post(
    "/auth/passkey/register/verify",
    { userId, response: await auth.register(options.challenge) },
    rsv,
  );
  expect(verify.status, await verify.clone().text()).toBe(200);
  return { cookie: cookieOf(verify), principalId: userId };
}

const pemOf = async (k: CryptoKey) => {
  const spki = new Uint8Array((await crypto.subtle.exportKey("spki", k)) as ArrayBuffer);
  return `-----BEGIN PUBLIC KEY-----\n${btoa(String.fromCharCode(...spki)).match(/.{1,64}/g)!.join("\n")}\n-----END PUBLIC KEY-----`;
};
const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));

let approver: { cookie: string; principalId: string; auth: SoftwareAuthenticator };
let stranger: { cookie: string; principalId: string; auth: SoftwareAuthenticator };
let tierPem: string;
let tierKeys: CryptoKeyPair;

beforeAll(async () => {
  await authority().createPrincipalWithCapabilities("admin-under-test", [...ADMIN_SCOPES]);
  const a = await SoftwareAuthenticator.create(RP_ID, ORIGIN);
  approver = { ...(await register(a, (env as { BOOTSTRAP_CODE?: string }).BOOTSTRAP_CODE)), auth: a };
  const invite = await authority().createInviteToken("admin-under-test", ["bridgeCert"], 3600);
  const st = await SoftwareAuthenticator.create(RP_ID, ORIGIN);
  stranger = { ...(await register(st, undefined, invite.token)), auth: st };

  // The approver's machine: a tier the authority mints for THEM. Its .1.1
  // names the approver, which is how a step-up request finds its human.
  tierKeys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const tier = await authority().mintIssuingCa({
    subject: approver.principalId,
    identity: principalIdentity(wimseTrustDomain(LOCAL_ENV), approver.principalId),
    publicKeyPem: await pemOf(tierKeys.publicKey),
    scopes: ["bridgeCert"],
    authMethod: "passkey",
  });
  tierPem = tier.certificate;
});

/** A fresh task under the approver's tier, and what its agent would send. */
async function agent(
  over: { type?: string; params?: Record<string, string>; tier?: { pem: string; keys: CryptoKeyPair } } = {},
) {
  const tp = over.tier?.pem ?? tierPem;
  const tk = over.tier?.keys ?? tierKeys;
  const mtls = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const signing = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const { epoch } = await authority().getAuthorityState();
  const task = await mintTaskCertPair(tp, tk.privateKey, await pemOf(mtls.publicKey), await pemOf(signing.publicKey), {
    task: `t-${crypto.randomUUID().slice(0, 8)}`,
    goalHash: "ab".repeat(32),
    scopes: ["bridgeCert"],
    epoch,
  });
  const taskCert = task.certificates.signing;
  const x = new X509Certificate(taskCert);
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  const action: StepUpAction = {
    type: over.type ?? "release",
    params: over.params ?? { commit: "c0ffee", env: "prod" },
    taskId: certTaskScope(x)!.task,
    requesterSpkiSha256: await sha256(new Uint8Array(x.publicKey.rawData)),
    nonce,
  };
  const sign = async (a: StepUpAction) =>
    b64u(await crypto.subtle.sign({ name: "Ed25519" }, signing.privateKey, await stepUpRequestSigningInput(a)));
  const body = {
    task_cert: taskCert,
    chain: [tp],
    action: { type: action.type, params: action.params, nonce: b64u(nonce) },
    proof: await sign(action),
  };
  return { taskCert, action, body, sign };
}

/** Start a request and return its codes. */
async function requested(over?: Parameters<typeof agent>[0]) {
  const a = await agent(over);
  const res = await post("/step-up/request", a.body);
  expect(res.status, await res.clone().text()).toBe(200);
  const r = (await res.json()) as { device_code: string; user_code: string; action: string; action_digest: string };
  // The route echoes the action's canonical bytes so the agent can check the
  // authority is asking the human about exactly what it sent.
  const { actionCanonical } = await import("./step-up");
  expect(r.action).toBe(b64u(actionCanonical(a.action)));
  return { ...a, deviceCode: r.device_code, userCode: r.user_code, device_code: r.device_code, user_code: r.user_code };
}

async function approveWith(
  who: { cookie: string },
  auth: SoftwareAuthenticator,
  userCode: string,
  opts: { uv?: boolean; challenge?: string } = {},
) {
  let challenge = opts.challenge;
  if (!challenge) {
    const o = await post("/step-up/options", { user_code: userCode }, approver.cookie);
    expect(o.status, await o.clone().text()).toBe(200);
    challenge = ((await o.json()) as { options: { challenge: string } }).options.challenge;
  }
  return post(
    "/step-up/approve",
    { user_code: userCode, response: await auth.authenticate(challenge, { uv: opts.uv }) },
    who.cookie,
  );
}

describe("step-up.online.flow", () => {
  it("request → approve → collect yields a certificate the OFFLINE verifier accepts", async () => {
    const r = await requested();

    // Before the human acts, the agent is told to keep polling.
    const early = await post("/step-up/token", { device_code: r.device_code });
    expect(await early.json()).toEqual({ error: "authorization_pending" });

    // The page shows the approver what they are approving.
    const page = await get(`/step-up?code=${r.user_code}`, approver.cookie);
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain("release");
    expect(html).toContain("c0ffee");

    const ok = await approveWith(approver, approver.auth, r.user_code);
    expect(ok.status, await ok.clone().text()).toBe(200);

    const tok = await post("/step-up/token", { device_code: r.device_code });
    expect(tok.status, await tok.clone().text()).toBe(200);
    const { certificate } = (await tok.json()) as { certificate: string };

    const verdict = await checkStepUp(
      new X509Certificate(r.taskCert),
      new X509Certificate(certificate),
      r.action,
      { method: "passkey-uv", maxAgeS: 300 },
      new Date(),
    );
    expect(verdict).toEqual({ ok: true });
  });

  it("the WebAuthn challenge handed out IS stepUpChallenge(action)", async () => {
    // D2. If it were a random server nonce the assertion would prove a tap,
    // not a tap on THIS action.
    const r = await requested();
    const o = await post("/step-up/options", { user_code: r.user_code }, approver.cookie);
    const { options } = (await o.json()) as {
      options: { challenge: string; userVerification: string; allowCredentials: { id: string }[] };
    };
    expect(options.challenge).toBe(b64u(await stepUpChallenge(r.action)));
    expect(options.userVerification).toBe("required");
    expect(options.allowCredentials.map((c) => c.id)).toEqual([approver.auth.credentialIdB64u]);
  });

  it("collects ONCE — a second collect of the same device code is invalid_grant", async () => {
    const r = await requested();
    expect((await approveWith(approver, approver.auth, r.user_code)).status).toBe(200);
    expect((await post("/step-up/token", { device_code: r.device_code })).status).toBe(200);
    const again = await post("/step-up/token", { device_code: r.device_code });
    expect(await again.json()).toEqual({ error: "invalid_grant" });
  });

  it("approves ONCE — a second approval of the same request is refused", async () => {
    const r = await requested();
    const o = await post("/step-up/options", { user_code: r.user_code }, approver.cookie);
    const { options } = (await o.json()) as { options: { challenge: string } };
    expect((await approveWith(approver, approver.auth, r.user_code, { challenge: options.challenge })).status).toBe(200);
    const second = await approveWith(approver, approver.auth, r.user_code, { challenge: options.challenge });
    expect(second.status).toBe(409);
  });

  it("two CONCURRENT approvals mint one certificate, not two", async () => {
    // A double-click, or two tabs. Both assertions verify — the challenge is
    // the action's, not single-use. This pins the observable property: one
    // mint, the other refused.
    //
    // It does NOT exercise the claim's compare-and-swap, and a mutation
    // removing it survives — measured. Between approveStepUp's 'pending' read
    // and the claim there is only crypto and cached imports, no I/O that lets
    // the Durable Object deliver another request, so the second approval is
    // refused by the read, never by the claim. The CAS stays as the guard for
    // the day something in that window does real I/O; until then it is an
    // equivalent mutant, recorded here rather than papered over with a test
    // that only looks like it reaches it.
    const r = await requested();
    const o = await post("/step-up/options", { user_code: r.user_code }, approver.cookie);
    const { options } = (await o.json()) as { options: { challenge: string } };
    const [x, y] = await Promise.all([
      approveWith(approver, approver.auth, r.user_code, { challenge: options.challenge }),
      approveWith(approver, approver.auth, r.user_code, { challenge: options.challenge }),
    ]);
    expect([x.status, y.status].sort()).toEqual([200, 409]);
  });

  it("deny ends it: the agent is told access_denied and the request cannot then be approved", async () => {
    const r = await requested();
    expect((await post("/step-up/deny", { user_code: r.user_code }, approver.cookie)).status).toBe(200);
    expect(await (await post("/step-up/token", { device_code: r.device_code })).json()).toEqual({
      error: "access_denied",
    });
    const o = await post("/step-up/options", { user_code: r.user_code }, approver.cookie);
    expect(o.status).toBe(409);
  });
});

describe("step-up.online.request", () => {
  it("refuses a proof that does not verify under the task key", async () => {
    const a = await agent();
    const res = await post("/step-up/request", { ...a.body, proof: b64u(new Uint8Array(64)) });
    expect(res.status).toBe(401);
  });

  it("refuses a proof for a DIFFERENT action — the proof binds the request to its action", async () => {
    // A valid signature by the right key, over another nonce. Without the
    // binding, a proof captured once could file any action.
    const a = await agent();
    const other = { ...a.action, nonce: crypto.getRandomValues(new Uint8Array(16)) };
    const res = await post("/step-up/request", { ...a.body, proof: await a.sign(other) });
    expect(res.status).toBe(401);
  });

  it("refuses a chain that does not reach this authority's root", async () => {
    // The tier with its root signature broken: the last byte of a
    // certificate's DER is the end of its signature. Same subject, same key,
    // same everything a name-based check would read — not signed by us.
    const a = await agent();
    const der = Uint8Array.from(atob(tierPem.replace(/-----[A-Z ]+-----|\s/g, "")), (c) => c.charCodeAt(0));
    der[der.length - 1]! ^= 0x01;
    const broken = `-----BEGIN CERTIFICATE-----\n${btoa(String.fromCharCode(...der)).match(/.{1,64}/g)!.join("\n")}\n-----END CERTIFICATE-----`;
    const res = await post("/step-up/request", { ...a.body, chain: [broken] });
    expect(res.status).toBe(400);
    expect(await res.text()).toMatch(/invalid_chain/);
  });

  it("caps pending requests per network, so one source cannot fill the table", async () => {
    // The route limiter is unbound in the pool (it fails open, as in a
    // deployment that forgot it), so this is the DO's own cap holding alone.
    const { STEP_UP_PER_SOURCE_CAP } = await import("./signing-authority");
    const ip = "198.51.100.7";
    const send = async () => {
      const a = await agent();
      return worker.fetch(
        new Request(`${ORIGIN}/step-up/request`, {
          method: "POST",
          headers: { "content-type": "application/json", "cf-connecting-ip": ip },
          body: JSON.stringify(a.body),
        }),
        { ...env, ...LOCAL_ENV } as never,
      );
    };
    for (let i = 0; i < STEP_UP_PER_SOURCE_CAP; i++) expect((await send()).status).toBe(200);
    expect((await send()).status).toBe(429);
    // Another network is unaffected.
    const other = await agent();
    const res = await worker.fetch(
      new Request(`${ORIGIN}/step-up/request`, {
        method: "POST",
        headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.50" },
        body: JSON.stringify(other.body),
      }),
      { ...env, ...LOCAL_ENV } as never,
    );
    expect(res.status).toBe(200);
  });

  it("refuses a malformed action with a reason", async () => {
    const a = await agent();
    const res = await post("/step-up/request", { ...a.body, action: { ...a.body.action, type: "DROP TABLE" } });
    expect(res.status).toBe(400);
    expect(await res.text()).toMatch(/invalid_action/);
  });
});

describe("step-up.online.approver", () => {
  it("only the approver sees the request — anyone else gets the same 404 as a code that does not exist", async () => {
    const r = await requested();
    const seen = await get(`/step-up?code=${r.user_code}`, stranger.cookie);
    const none = await get(`/step-up?code=BCDF-GHJK`, stranger.cookie);
    expect(seen.status).toBe(404);
    expect(none.status).toBe(404);
    expect(await seen.text()).toBe(await none.text());
    expect((await post("/step-up/options", { user_code: r.user_code }, stranger.cookie)).status).toBe(404);
  });

  it("another user cannot approve, even with a valid assertion of their own", async () => {
    const r = await requested();
    const o = await post("/step-up/options", { user_code: r.user_code }, approver.cookie);
    const { options } = (await o.json()) as { options: { challenge: string } };
    const res = await approveWith(stranger, stranger.auth, r.user_code, { challenge: options.challenge });
    expect(res.status).toBe(404);
  });

  it("another user cannot deny someone else's request", async () => {
    const r = await requested();
    expect((await post("/step-up/deny", { user_code: r.user_code }, stranger.cookie)).status).toBe(404);
    // Still pending for its real approver.
    expect(await (await post("/step-up/token", { device_code: r.device_code })).json()).toEqual({
      error: "authorization_pending",
    });
  });

  it("the approver's session with SOMEONE ELSE'S credential is refused", async () => {
    // The session says who is approving; the credential says who was
    // present. Both must be the approver.
    const r = await requested();
    const o = await post("/step-up/options", { user_code: r.user_code }, approver.cookie);
    const { options } = (await o.json()) as { options: { challenge: string } };
    const res = await approveWith(approver, stranger.auth, r.user_code, { challenge: options.challenge });
    expect(res.status).toBe(401);
  });

  it("an assertion without user verification is refused (D5)", async () => {
    // UP alone proves someone touched it, not WHO.
    const r = await requested();
    const res = await approveWith(approver, approver.auth, r.user_code, { uv: false });
    expect(res.status).toBe(401);
    // And the request is still pending: a refused approval burns nothing.
    expect(await (await post("/step-up/token", { device_code: r.device_code })).json()).toEqual({
      error: "authorization_pending",
    });
  });

  it("an assertion over a different challenge is refused — a login tap is not an approval", async () => {
    const r = await requested();
    const login = await post("/auth/passkey/login/options", {});
    const { challenge } = (await login.json()) as { challenge: string };
    const res = await approveWith(approver, approver.auth, r.user_code, { challenge });
    expect(res.status).toBe(401);
  });

  it("the page escapes what the agent sent — params are attacker-controlled", async () => {
    const r = await requested({ params: { note: '<script>alert(1)</script>"><img src=x onerror=1>' } });
    const html = await (await get(`/step-up?code=${r.user_code}`, approver.cookie)).text();
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
  });
});

// ── deploy/1 (mint-path spec §6, notme-bdeeb5) ───────────────────────────

const COMMIT = "0123456789abcdef0123456789abcdef01234567";
const DEPLOY = { type: "deploy", params: { commit: COMMIT, environment: "production" } };

/** A user invited with `scopes`, and a tier the authority minted for their machine. */
async function invitedWithTier(scopes: string[]) {
  const invite = await authority().createInviteToken("admin-under-test", scopes, 3600);
  const auth = await SoftwareAuthenticator.create(RP_ID, ORIGIN);
  const user = { ...(await register(auth, undefined, invite.token)), auth };
  const keys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const tier = await authority().mintIssuingCa({
    subject: user.principalId,
    identity: principalIdentity(wimseTrustDomain(LOCAL_ENV), user.principalId),
    publicKeyPem: await pemOf(keys.publicKey),
    scopes: ["bridgeCert"],
    authMethod: "passkey",
  });
  return { ...user, tier: { pem: tier.certificate, keys } };
}

async function approveAs(u: { cookie: string; auth: SoftwareAuthenticator }, userCode: string) {
  const o = await post("/step-up/options", { user_code: userCode }, u.cookie);
  expect(o.status, await o.clone().text()).toBe(200);
  const { options } = (await o.json()) as { options: { challenge: string } };
  return post("/step-up/approve", { user_code: userCode, response: await u.auth.authenticate(options.challenge) }, u.cookie);
}

describe("step-up.online.deploy", () => {
  it("a deploy approved by a deployApprove holder yields deploy/1 that checkDeploy accepts", async () => {
    const r = await requested(DEPLOY);
    expect((await approveWith(approver, approver.auth, r.user_code)).status).toBe(200);
    const tok = await post("/step-up/token", { device_code: r.device_code });
    const { certificate } = (await tok.json()) as { certificate: string };
    expect(await checkDeploy(new X509Certificate(r.taskCert), new X509Certificate(certificate), r.action, new Date())).toEqual({
      ok: true,
    });
  });

  it("an invited user without deployApprove: their agent's deploy request is refused, a generic step-up is not", async () => {
    const u = await invitedWithTier(["bridgeCert"]);
    const d = await agent({ ...DEPLOY, tier: u.tier });
    const res = await post("/step-up/request", d.body);
    expect(res.status, await res.clone().text()).toBe(403);
    expect(await res.text()).toMatch(/deployApprove/);
    // Control: the same user's agent may still ask for a generic step-up.
    const g = await agent({ tier: u.tier });
    expect((await post("/step-up/request", g.body)).status).toBe(200);
  });

  it("invited WITH deployApprove (the admin ticked it): the deploy goes through end to end", async () => {
    const u = await invitedWithTier(["bridgeCert", "deployApprove"]);
    const d = await agent({ ...DEPLOY, tier: u.tier });
    const res = await post("/step-up/request", d.body);
    expect(res.status, await res.clone().text()).toBe(200);
    const { user_code, device_code } = (await res.json()) as { user_code: string; device_code: string };
    expect((await approveAs(u, user_code)).status).toBe(200);
    const { certificate } = (await (await post("/step-up/token", { device_code })).json()) as { certificate: string };
    expect(await checkDeploy(new X509Certificate(d.taskCert), new X509Certificate(certificate), d.action, new Date())).toEqual({
      ok: true,
    });
  });

  it("an admin grants deployApprove to someone already joined, and their deploy is then accepted", async () => {
    const u = await invitedWithTier(["bridgeCert"]);
    const d = await agent({ ...DEPLOY, tier: u.tier });
    expect((await post("/step-up/request", d.body)).status).toBe(403);
    const g = await post(`/principals/${encodeURIComponent(u.principalId)}/grant`, { scope: "deployApprove" }, approver.cookie);
    expect(g.status, await g.clone().text()).toBe(200);
    expect(await g.json()).toMatchObject({ granted: true, scope: "deployApprove" });
    expect((await post("/step-up/request", (await agent({ ...DEPLOY, tier: u.tier })).body)).status).toBe(200);
  });

  it("a grant revoked AFTER the request stops the approval: nothing is minted", async () => {
    const u = await invitedWithTier(["bridgeCert", "deployApprove"]);
    const d = await agent({ ...DEPLOY, tier: u.tier });
    const res = await post("/step-up/request", d.body);
    expect(res.status).toBe(200);
    const { user_code, device_code } = (await res.json()) as { user_code: string; device_code: string };
    const rv = await post(`/principals/${encodeURIComponent(u.principalId)}/revoke`, { scope: "deployApprove" }, approver.cookie);
    expect(rv.status, await rv.clone().text()).toBe(200);
    const a = await approveAs(u, user_code);
    expect(a.status, await a.clone().text()).toBe(403);
    expect(await (await post("/step-up/token", { device_code })).json()).toEqual({ error: "authorization_pending" });
  });

  it("a malformed deploy (an abbreviated commit) is refused at request", async () => {
    const d = await agent({ type: "deploy", params: { commit: "c0ffee", environment: "production" } });
    const res = await post("/step-up/request", d.body);
    expect(res.status).toBe(400);
    expect(await res.text()).toMatch(/commit/);
  });
});

describe("principals.grant", () => {
  it("only deployApprove, only by an administrator holding it, only to someone who exists", async () => {
    const u = await invitedWithTier(["bridgeCert"]);
    const other = await invitedWithTier(["bridgeCert"]);
    const path = `/principals/${encodeURIComponent(other.principalId)}/grant`;
    // A non-admin cannot grant, not even a scope they hold.
    expect((await post(path, { scope: "bridgeCert" }, u.cookie)).status).toBe(403);
    expect((await post(path, { scope: "deployApprove" })).status).toBe(401);
    expect((await post(path, { scope: "noSuchScope" }, approver.cookie)).status).toBe(400);
    // Controlled: an admin cannot raise someone already inside to admin,
    // minting or signing this way. Those come only with an invite.
    for (const scope of ["authorityManage", "certMint", "sign:git", "sign:attestation"]) {
      expect((await post(path, { scope }, approver.cookie)).status, scope).toBe(400);
    }
    expect(await authority().getPrincipalScopes(other.principalId)).toEqual(["bridgeCert"]);
    expect((await post("/principals/nobody-at-all/grant", { scope: "deployApprove" }, approver.cookie)).status).toBe(404);
    // Idempotent: a live grant is reported, not duplicated.
    expect(await (await post(path, { scope: "deployApprove" }, approver.cookie)).json()).toMatchObject({ granted: true });
    expect(await (await post(path, { scope: "deployApprove" }, approver.cookie)).json()).toMatchObject({ granted: false });
  });
});

describe("principals.grant.subset", () => {
  it("an administrator who does not hold deployApprove cannot grant it (ADR-008's subset rule)", async () => {
    const opsInvite = await authority().createInviteToken("admin-under-test", ["bridgeCert", "authorityManage"], 3600);
    const opsAuth = await SoftwareAuthenticator.create(RP_ID, ORIGIN);
    const ops = await register(opsAuth, undefined, opsInvite.token);
    const target = await invitedWithTier(["bridgeCert"]);
    const res = await post(`/principals/${encodeURIComponent(target.principalId)}/grant`, { scope: "deployApprove" }, ops.cookie);
    expect(res.status, await res.clone().text()).toBe(403);
    expect(await authority().getPrincipalScopes(target.principalId)).toEqual(["bridgeCert"]);
  });
});
