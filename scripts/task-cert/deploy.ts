/**
 * Deploy approval, the machine's half (deploy/1; ADR-024 D9-D10, notme-d6c246).
 *
 * A task asks notme to put ONE deploy (commit, environment, repo) in front
 * of the human whose machine it is; the human taps a user-verified passkey;
 * notme mints a deploy/1 certificate for the task's own signing key. This
 * module is the requester and the verifier a deploy gate runs:
 *
 *   requestDeployApproval  POST /step-up/request, proof by the task key; checks
 *                          the authority echoes exactly the action it was sent.
 *   pollDeployApproval     POST /step-up/token until a certificate or an RFC 8628
 *                          terminal error.
 *   verifyDeployApproval   OFFLINE: the task chains root → tier → task, the
 *                          deploy/1 chains to the same pinned root, and
 *                          checkDeploy holds at `at` (deploy/1, passkey-uv, at
 *                          most 300 s old, this exact commit and environment).
 *   spendDeploySerial      D8: one approval, one deploy. A serial is recorded
 *                          with an exclusive create; a second spend is refused.
 *
 * Revocation by epoch is NOT checked here (no network); the pinned root is
 * the trust anchor, as for `task-cert verify`.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { X509Certificate } from "@peculiar/x509";
import {
  type StepUpAction,
  actionCanonical,
  checkDeploy,
  deployParamsProblem,
  stepUpRequestSigningInput,
} from "../../worker/src/step-up";
import { verifyChain } from "./lib";

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const b64url = (b: Uint8Array) => b64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

export interface DeployParams {
  commit: string;
  environment: string;
  repo?: string;
}

/** The action for this task's signing certificate: task id and key hash come from the certificate. */
export async function deployAction(taskSigningPem: string, p: DeployParams, nonce?: Uint8Array): Promise<StepUpAction> {
  const params: Record<string, string> = { commit: p.commit, environment: p.environment, ...(p.repo ? { repo: p.repo } : {}) };
  const problem = deployParamsProblem(params);
  if (problem) throw new Error(problem);
  const { certTaskScope } = await import("../../worker/src/cert-authority");
  const task = new X509Certificate(taskSigningPem);
  const scope = certTaskScope(task);
  if (!scope) throw new Error("not a task certificate: no .1.9 task scope");
  return {
    type: "deploy",
    params,
    taskId: scope.task,
    requesterSpkiSha256: new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(task.publicKey.rawData))),
    nonce: nonce ?? crypto.getRandomValues(new Uint8Array(16)),
  };
}

type Fetch = typeof fetch;

export interface DeployRequest {
  deviceCode: string;
  userCode: string;
  verificationUri: string;
  expiresIn: number;
  interval: number;
}

/**
 * File the request. Refuses unless the authority's echo of the action is
 * byte-identical to the one this machine built, so the human is shown what
 * the agent actually asked for.
 */
export async function requestDeployApproval(opts: {
  authority: string;
  action: StepUpAction;
  taskSigningPem: string;
  signingKey: CryptoKey;
  tierPem: string;
  fetch?: Fetch;
}): Promise<DeployRequest> {
  const f = opts.fetch ?? fetch;
  const proof = b64url(
    new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, opts.signingKey, new Uint8Array(await stepUpRequestSigningInput(opts.action)))),
  );
  const res = await f(`${opts.authority}/step-up/request`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      task_cert: opts.taskSigningPem,
      chain: [opts.tierPem],
      action: { type: opts.action.type, params: opts.action.params, nonce: b64url(opts.action.nonce) },
      proof,
    }),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`the authority refused the deploy request (${res.status}): ${text.slice(0, 300)}`);
  const r = JSON.parse(text) as {
    device_code?: unknown;
    user_code?: unknown;
    verification_uri?: unknown;
    action?: unknown;
    expires_in?: unknown;
    interval?: unknown;
  };
  if (r.action !== b64url(actionCanonical(opts.action))) {
    throw new Error("the authority echoed a different action than this machine sent; refusing to ask a human to approve it");
  }
  if (typeof r.device_code !== "string" || typeof r.user_code !== "string" || typeof r.verification_uri !== "string") {
    throw new Error("malformed step-up response");
  }
  return {
    deviceCode: r.device_code,
    userCode: r.user_code,
    verificationUri: r.verification_uri,
    expiresIn: typeof r.expires_in === "number" ? r.expires_in : 300,
    interval: typeof r.interval === "number" && r.interval > 0 ? r.interval : 5,
  };
}

/** Poll until the human decides. Resolves with the deploy/1 PEM; rejects on denial, expiry or an unknown answer. */
export async function pollDeployApproval(opts: {
  authority: string;
  deviceCode: string;
  intervalMs: number;
  deadline: number;
  fetch?: Fetch;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}): Promise<string> {
  const f = opts.fetch ?? fetch;
  const sleep = opts.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
  const now = opts.now ?? Date.now;
  for (;;) {
    const res = await f(`${opts.authority}/step-up/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ device_code: opts.deviceCode }),
    });
    const r = (await res.json().catch(() => ({}))) as { certificate?: unknown; error?: unknown };
    if (typeof r.certificate === "string") return r.certificate;
    if (r.error === "access_denied") throw new Error("the deploy was denied");
    if (r.error === "expired_token") throw new Error("the approval request expired before anyone approved it");
    if (r.error !== "authorization_pending") throw new Error(`unexpected answer from the authority: ${JSON.stringify(r).slice(0, 200)}`);
    if (now() >= opts.deadline) throw new Error("gave up waiting for an approval");
    await sleep(opts.intervalMs);
  }
}

export type DeployVerdict = { ok: true; serial: string } | { ok: false; reason: string };

/** The gate's offline check. Nothing here trusts the authority's word: chains, signatures and policy are all re-checked. */
export async function verifyDeployApproval(opts: {
  rootPem: string;
  tierPem: string;
  taskSigningPem: string;
  deployPem: string;
  action: StepUpAction;
  at?: Date;
}): Promise<DeployVerdict> {
  const at = opts.at ?? new Date();
  const chain = await verifyChain(opts.rootPem, opts.tierPem, opts.taskSigningPem, at);
  if (!chain.ok) return { ok: false, reason: `task: ${chain.reason}` };
  const root = new X509Certificate(opts.rootPem);
  const deploy = new X509Certificate(opts.deployPem);
  if (!(await deploy.verify({ publicKey: await root.publicKey.export(), signatureOnly: true }))) {
    return { ok: false, reason: "the deploy approval's signature does not verify under the pinned root" };
  }
  const v = await checkDeploy(new X509Certificate(opts.taskSigningPem), deploy, opts.action, at);
  if (!v.ok) return v;
  return { ok: true, serial: deploy.serialNumber };
}

/**
 * Record a deploy approval as used (D8). Exclusive create of
 * `<dir>/<serial>`: of two spends of one serial, exactly one succeeds.
 */
export function spendDeploySerial(dir: string, serial: string, record: Record<string, unknown>): boolean {
  if (!/^[0-9a-f]{1,64}$/i.test(serial)) throw new Error(`not a certificate serial: ${serial}`);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    writeFileSync(join(dir, serial.toLowerCase()), JSON.stringify(record) + "\n", { flag: "wx", mode: 0o600 });
    return true;
  } catch (e) {
    if ((e as { code?: string }).code === "EEXIST") return false;
    throw e;
  }
}
