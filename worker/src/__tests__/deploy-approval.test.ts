/**
 * deploy-approval.test.ts — the gate ship-prod runs before it deploys
 * (notme-d6c246), end to end against a fake authority.
 *
 * Only the network is faked. The machine's root, tier and keys are real and
 * on disk the way task-cert enroll leaves them; the fake authority checks the
 * task key's real request proof and mints real deploy/1 certificates with a
 * real root key, so the gate's offline verification runs on genuine
 * certificates. Each refusal has a positive control in "approved".
 */
import { BasicConstraintsExtension, KeyUsageFlags, KeyUsagesExtension, X509Certificate, X509CertificateGenerator } from "@peculiar/x509";
import { existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { mintIssuingCaCert } from "../cert-authority";
import { ED25519 } from "../platform";
import { type StepUpAction, actionCanonical, mintStepUpCert, stepUpRequestSigningInput } from "../step-up";
import { exportPrivateKeyPem, generateTierKey } from "../../../scripts/task-cert/lib";
import { spendDeploySerial } from "../../../scripts/task-cert/deploy";
import { runDeployGate } from "../../../scripts/deploy-approval";

const ROOT_NAME = "CN=signet-authority,O=notme";
const COMMIT = "0123456789abcdef0123456789abcdef01234567";
const AUTH = "https://authority.test";

let root: CryptoKeyPair;
let tierDir: string;

beforeAll(async () => {
  root = (await crypto.subtle.generateKey(ED25519, true, ["sign", "verify"])) as CryptoKeyPair;
  const rootCert = await X509CertificateGenerator.createSelfSigned({
    name: ROOT_NAME,
    notBefore: new Date(Date.now() - 86_400_000),
    notAfter: new Date(Date.now() + 86_400_000 * 365),
    signingAlgorithm: ED25519,
    keys: root,
    serialNumber: "01",
    extensions: [new BasicConstraintsExtension(true, 1, true), new KeyUsagesExtension(KeyUsageFlags.keyCertSign, true)],
  });
  const tier = await generateTierKey();
  const tierCert = await mintIssuingCaCert("alice", "wimse://notme.bot/principal/alice", tier.pem, root.privateKey, {
    scopes: ["bridgeCert"],
    epoch: 3,
    authMethod: "passkey",
    criteria: [{ name: "agent-session", version: 1 }],
  });
  tierDir = mkdtempSync(join(tmpdir(), "deploy-gate-tier-"));
  writeFileSync(join(tierDir, "root.pem"), rootCert.toString("pem"));
  writeFileSync(join(tierDir, "tier.pem"), tierCert.certificate);
  writeFileSync(join(tierDir, "tier.key.pem"), await exportPrivateKeyPem(tier.privateKey));
  writeFileSync(join(tierDir, "tier.json"), JSON.stringify({ epoch: 3 }));
});

const b64u = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromB64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));

interface FakeOpts {
  /** What the token endpoint answers after `pending` polls. */
  answer?: "approve" | "deny" | "expire";
  pending?: number;
  /** Mutate the action the fake authority approves (an authority approving something else). */
  approve?: (a: StepUpAction) => StepUpAction;
  /** Sign with this key instead of the root's. */
  signWith?: CryptoKey;
  /** Echo a different action than the one received. */
  badEcho?: boolean;
  assertedAgoS?: number;
  /** A fixed serial, to replay one approval across runs. */
  serial?: string;
}

/** An authority that checks the request proof for real and mints for real. */
function fakeAuthority(o: FakeOpts = {}) {
  let action: StepUpAction | null = null;
  let taskPem = "";
  let polls = 0;
  const calls: string[] = [];
  const f = (async (url: string, init?: RequestInit) => {
    const path = new URL(url).pathname;
    calls.push(path);
    const body = JSON.parse(String(init?.body ?? "{}"));
    if (path === "/step-up/request") {
      taskPem = body.task_cert;
      const task = new X509Certificate(taskPem);
      const { certTaskScope } = await import("../cert-authority");
      action = {
        type: body.action.type,
        params: body.action.params,
        taskId: certTaskScope(task)!.task,
        requesterSpkiSha256: new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(task.publicKey.rawData))),
        nonce: fromB64u(body.action.nonce),
      };
      const ok = await crypto.subtle.verify(
        { name: "Ed25519" },
        await task.publicKey.export(),
        fromB64u(body.proof),
        new Uint8Array(await stepUpRequestSigningInput(action)),
      );
      if (!ok) return Response.json({ error: "invalid_proof" }, { status: 401 });
      const echoed = o.badEcho ? { ...action, params: { ...action.params, environment: "staging" } } : action;
      return Response.json({
        device_code: "dc",
        user_code: "ABCD-EFGH",
        verification_uri: `${AUTH}/step-up?code=ABCD-EFGH`,
        action: b64u(actionCanonical(echoed)),
        expires_in: 300,
        interval: 5,
      });
    }
    if (path === "/step-up/token") {
      if (polls++ < (o.pending ?? 1)) return Response.json({ error: "authorization_pending" }, { status: 400 });
      if (o.answer === "deny") return Response.json({ error: "access_denied" }, { status: 400 });
      if (o.answer === "expire") return Response.json({ error: "expired_token" }, { status: 400 });
      const assertedAt = new Date(Math.floor(Date.now() / 1000) * 1000 - (o.assertedAgoS ?? 0) * 1000);
      const pem = await mintStepUpCert(o.signWith ?? root.privateKey, taskPem, {
        action: o.approve ? o.approve(action!) : action!,
        approval: { approver: "alice", method: "passkey-uv", assertedAt },
        epoch: 3,
        pin: { serial: o.serial ?? "7a" + Math.floor(Math.random() * 1e8).toString(16), notBefore: assertedAt, notAfter: new Date(assertedAt.getTime() + 900_000) },
      });
      return Response.json({ certificate: pem });
    }
    return new Response("not found", { status: 404 });
  }) as unknown as typeof fetch;
  return { fetch: f, calls };
}

function gate(fake: ReturnType<typeof fakeAuthority>, over: Partial<Parameters<typeof runDeployGate>[0]> = {}) {
  const evidenceDir = over.evidenceDir ?? mkdtempSync(join(tmpdir(), "deploy-gate-ev-"));
  const lines: string[] = [];
  const run = runDeployGate(
    { environment: "production", commit: COMMIT, repo: "agentic-research/notme", tierDir, evidenceDir, authority: AUTH, ...over },
    { fetch: fake.fetch, sleep: async () => {}, env: {}, log: (l) => lines.push(l) },
  );
  return { run, evidenceDir, lines };
}

describe("deploy.gate", () => {
  it("approved — a tap for THIS commit to production verifies against the pinned root, is spent, and is kept", async () => {
    const fake = fakeAuthority({ pending: 2 });
    const g = gate(fake);
    const r = await g.run;
    expect(r).toMatchObject({ ok: true, mode: "approved" });
    const serial = (r as { serial: string }).serial;
    expect(existsSync(join(g.evidenceDir, "deploy-approvals", "production", "spent", serial.toLowerCase()))).toBe(true);
    expect(readdirSync(join(g.evidenceDir, "deploy-approvals", "production")).some((f: string) => f.startsWith(COMMIT))).toBe(true);
    expect(g.lines.join("\n")).toContain(`${AUTH}/step-up?code=ABCD-EFGH`);
    expect(fake.calls.filter((c) => c === "/step-up/token")).toHaveLength(3);
  });

  it("refuses an approval for another commit — an authority approving something else gets nowhere", async () => {
    const fake = fakeAuthority({ approve: (a) => ({ ...a, params: { ...a.params, commit: "f".repeat(40) } }) });
    expect(await gate(fake).run).toMatchObject({ ok: false, reason: /did not verify/ });
  });

  it("refuses an approval not signed by the pinned root", async () => {
    const other = (await crypto.subtle.generateKey(ED25519, true, ["sign", "verify"])) as CryptoKeyPair;
    expect(await gate(fakeAuthority({ signWith: other.privateKey })).run).toMatchObject({ ok: false, reason: /pinned root/ });
  });

  it("refuses when this machine's tier does not chain to the pinned root, even if the approval does", async () => {
    // root.pem replaced by another root (same name), which also signs the
    // approval: only the task-chain check can refuse this.
    const other = (await crypto.subtle.generateKey(ED25519, true, ["sign", "verify"])) as CryptoKeyPair;
    const otherRoot = await X509CertificateGenerator.createSelfSigned({
      name: ROOT_NAME,
      notBefore: new Date(Date.now() - 86_400_000),
      notAfter: new Date(Date.now() + 86_400_000),
      signingAlgorithm: ED25519,
      keys: other,
      serialNumber: "02",
      extensions: [new BasicConstraintsExtension(true, 1, true), new KeyUsagesExtension(KeyUsageFlags.keyCertSign, true)],
    });
    const dir = mkdtempSync(join(tmpdir(), "deploy-gate-tier2-"));
    for (const f of ["tier.pem", "tier.key.pem", "tier.json"]) writeFileSync(join(dir, f), readFileSync(join(tierDir, f)));
    writeFileSync(join(dir, "root.pem"), otherRoot.toString("pem"));
    expect(await gate(fakeAuthority({ signWith: other.privateKey }), { tierDir: dir }).run).toMatchObject({
      ok: false,
      reason: /task: tier signature/,
    });
  });

  it("one approval is one deploy: a serial already spent here is refused, even on a fresh, valid approval", async () => {
    const first = gate(fakeAuthority({ serial: "7abc01" }));
    expect(await first.run).toMatchObject({ ok: true, serial: "7abc01" });
    const again = gate(fakeAuthority({ serial: "7abc01" }), { evidenceDir: first.evidenceDir });
    expect(await again.run).toEqual({ ok: false, reason: "deploy approval 7abc01 was already used" });
  });

  it("refuses an approval older than 300 s", async () => {
    expect(await gate(fakeAuthority({ assertedAgoS: 301 })).run).toMatchObject({
      ok: false,
      reason: /older than policy allows/,
    });
  });

  it("stops before anyone is asked when the authority echoes a different action", async () => {
    const fake = fakeAuthority({ badEcho: true });
    await expect(gate(fake).run).rejects.toThrow(/different action/);
    expect(fake.calls).not.toContain("/step-up/token");
  });

  it("a denial or an expiry ends it with no deploy", async () => {
    await expect(gate(fakeAuthority({ answer: "deny" })).run).rejects.toThrow(/denied/);
    await expect(gate(fakeAuthority({ answer: "expire" })).run).rejects.toThrow(/expired/);
  });

  it("refuses a short commit or an unknown environment before doing anything", async () => {
    const fake = fakeAuthority();
    expect(await gate(fake, { commit: "c0ffee" }).run).toMatchObject({ ok: false, reason: /40-character/ });
    expect(await gate(fake, { environment: "prod", authority: undefined }).run).toMatchObject({ ok: false, reason: /environment/ });
    expect(fake.calls).toEqual([]);
  });
});

describe("deploy.gate.spend", () => {
  it("one approval is one deploy: the second spend of a serial is refused", () => {
    const dir = mkdtempSync(join(tmpdir(), "deploy-spend-"));
    expect(spendDeploySerial(dir, "7ab", { n: 1 })).toBe(true);
    expect(spendDeploySerial(dir, "7AB", { n: 2 })).toBe(false);
    expect(readFileSync(join(dir, "7ab"), "utf8")).toContain('"n":1');
  });
});

describe("deploy.gate.override", () => {
  it("ALLOW_UNAPPROVED with a reason deploys without asking, and is logged", async () => {
    const fake = fakeAuthority();
    const g = gate(fake, { allowUnapproved: "first deploy of step-up to production" });
    expect(await g.run).toEqual({ ok: true, mode: "override" });
    const log = readFileSync(join(g.evidenceDir, "overrides.log"), "utf8");
    expect(log).toContain(COMMIT);
    expect(log).toContain("first deploy of step-up to production");
    expect(fake.calls).toEqual([]);
  });

  it("refuses a reason shorter than 12 characters, and one inherited from the shell; neither is logged", async () => {
    const short = gate(fakeAuthority(), { allowUnapproved: "yolo" });
    expect(await short.run).toMatchObject({ ok: false, reason: /reason/ });
    expect(existsSync(join(short.evidenceDir, "overrides.log"))).toBe(false);

    const evidenceDir = mkdtempSync(join(tmpdir(), "deploy-gate-ev-"));
    const inherited = await runDeployGate(
      { environment: "production", commit: COMMIT, tierDir, evidenceDir, authority: AUTH, allowUnapproved: "exported long ago" },
      { fetch: fakeAuthority().fetch, env: { ALLOW_UNAPPROVED: "exported long ago" }, log: () => {} },
    );
    expect(inherited).toMatchObject({ ok: false, reason: /shell/ });
    expect(existsSync(join(evidenceDir, "overrides.log"))).toBe(false);
  });
});

describe("deploy.gate.wired", () => {
  it("ship-prod runs deploy:approve for HEAD to production, after the checks and immediately before worker:deploy", () => {
    const tf = readFileSync(join(__dirname, "../../../Taskfile.yml"), "utf8");
    const ship = tf.slice(tf.indexOf("\n  ship-prod:"), tf.indexOf("\n  deploy:approve:"));
    const steps = [...ship.matchAll(/- task: ([a-z:-]+)/g)].map((m) => m[1]);
    expect(steps.indexOf("deploy:approve")).toBe(steps.indexOf("worker:deploy") - 1);
    expect(steps.indexOf("deploy:approve")).toBeGreaterThan(steps.indexOf("docs:check"));
    expect(ship).toMatch(/ENVIRONMENT: production/);
    expect(ship).toMatch(/COMMIT: "\{\{\.HEAD_SHA\}\}"/);
    const approve = tf.slice(tf.indexOf("\n  deploy:approve:"), tf.indexOf("\n  worker:build-local:"));
    expect(approve).toMatch(/scripts\/deploy-approval\.ts/);
  });
});
