#!/usr/bin/env -S pnpm exec tsx
/**
 * deploy-approval.ts — the gate ship-prod runs immediately before it deploys
 * (notme-d6c246). Nothing is deployed to an environment unless the human whose
 * machine this is approved THIS commit for THAT environment with a
 * user-verified passkey, moments ago, and the approval verifies offline.
 *
 *   deploy-approval.ts --environment production --commit <40-hex> [--repo owner/name]
 *                      [--allow-unapproved '<reason>'] [--tier-dir DIR] [--evidence-dir DIR]
 *
 * What it does, in order:
 *   1. mints a fresh task on this machine (task-cert's tier in --tier-dir,
 *      default ~/.notme/tier), goal "deploy <commit> to <environment>";
 *   2. files a deploy request with notme (POST /step-up/request), proven by
 *      the task key, and prints the approval link and code;
 *   3. waits for the tap (POST /step-up/token);
 *   4. verifies the deploy/1 OFFLINE against the root pinned at enroll:
 *      task chain, root signature, checkDeploy (deploy/1, passkey-uv, at
 *      most 300 s old, this exact commit and environment);
 *   5. spends its serial under <evidence>/deploy-approvals/<environment>/spent,
 *      so one approval is one deploy (ADR-024 D8), and writes the evidence.
 *
 * The one bypass, for emergencies and for the first deploy of a production
 * that has no /step-up yet: --allow-unapproved '<reason>' (at least 12
 * characters), appended to <evidence>/overrides.log. Like worker:promote's
 * ALLOW_UNVERIFIED, a value equal to an exported ALLOW_UNAPPROVED is refused:
 * an override is typed on the command line, never inherited from a shell.
 */
// FIRST: @peculiar/x509 3.x needs a Reflect polyfill loaded before it (notme-3ee3b0).
import "reflect-metadata";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir, userInfo } from "node:os";
import { join, resolve } from "node:path";
import { X509Certificate } from "@peculiar/x509";
import { actionDigest } from "../worker/src/step-up";
import { importPrivateKeyPem, mintTask } from "./task-cert/lib";
import {
  type DeployParams,
  deployAction,
  pollDeployApproval,
  requestDeployApproval,
  spendDeploySerial,
  verifyDeployApproval,
} from "./task-cert/deploy";

export const AUTHORITIES: Readonly<Record<string, string>> = {
  production: "https://auth.notme.bot",
  staging: "https://auth-staging.notme.bot",
};

export interface GateOptions {
  environment: string;
  commit: string;
  repo?: string;
  allowUnapproved?: string;
  tierDir: string;
  evidenceDir: string;
  /** Overrides AUTHORITIES[environment]; tests point it at a fake. */
  authority?: string;
}

export interface GateDeps {
  fetch?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  env?: Record<string, string | undefined>;
  log?: (line: string) => void;
}

export type GateResult = { ok: true; mode: "approved"; serial: string } | { ok: true; mode: "override" } | { ok: false; reason: string };

export async function runDeployGate(o: GateOptions, d: GateDeps = {}): Promise<GateResult> {
  const log = d.log ?? ((l: string) => console.log(l));
  const env = d.env ?? process.env;
  const now = d.now ?? Date.now;
  const authority = o.authority ?? AUTHORITIES[o.environment];
  if (!authority) return { ok: false, reason: `environment must be one of ${Object.keys(AUTHORITIES).join(", ")} (got '${o.environment}')` };
  if (!/^[0-9a-f]{40}$/.test(o.commit)) return { ok: false, reason: `commit must be the full 40-character HEAD sha (got '${o.commit}')` };

  // ── the bypass ──
  const reason = o.allowUnapproved ?? "";
  if (reason) {
    if (env.ALLOW_UNAPPROVED && env.ALLOW_UNAPPROVED === reason) {
      return { ok: false, reason: "ALLOW_UNAPPROVED came from the shell's environment; type it on the task command line (and unset ALLOW_UNAPPROVED)" };
    }
    if (reason.length < 12) return { ok: false, reason: "ALLOW_UNAPPROVED must state the reason (>= 12 characters), not just be set" };
    mkdirSync(o.evidenceDir, { recursive: true });
    let who = "unknown";
    try {
      who = userInfo().username;
    } catch {
      /* no passwd entry */
    }
    appendFileSync(
      join(o.evidenceDir, "overrides.log"),
      [new Date(now()).toISOString(), who, o.environment, o.commit, "deploy-approval", reason.replace(/[\t\n]/g, " ")].join("\t") + "\n",
    );
    log(`!!! DEPLOYING ${o.commit} TO ${o.environment} WITHOUT A DEPLOY APPROVAL`);
    log(`!!! reason: ${reason}`);
    log(`!!! logged to ${join(o.evidenceDir, "overrides.log")}`);
    return { ok: true, mode: "override" };
  }

  // ── 1. a fresh task on this machine ──
  const read = (f: string) => {
    const p = join(o.tierDir, f);
    if (!existsSync(p)) throw new Error(`no ${f} in ${o.tierDir} — enroll this machine first (task-cert enroll)`);
    return readFileSync(p, "utf8");
  };
  const tierPem = read("tier.pem");
  const rootPem = read("root.pem");
  if (new X509Certificate(tierPem).notAfter.getTime() - now() < 60_000) {
    return { ok: false, reason: "this machine's tier has expired or is about to: run task-cert renew, then retry" };
  }
  const meta = JSON.parse(read("tier.json")) as { epoch: number };
  const params: DeployParams = { commit: o.commit, environment: o.environment, ...(o.repo ? { repo: o.repo } : {}) };
  const task = await mintTask(tierPem, await importPrivateKeyPem(read("tier.key.pem")), {
    task: `deploy-${o.commit.slice(0, 12)}-${Array.from(crypto.getRandomValues(new Uint8Array(3)), (b) => b.toString(16).padStart(2, "0")).join("")}`,
    goal: `deploy ${o.commit} to ${o.environment}`,
    epoch: meta.epoch,
  });
  const taskSigningPem = task.certificates.signing;
  const signingKey = await importPrivateKeyPem(task.keys.signing);
  const action = await deployAction(taskSigningPem, params);

  // ── 2. ask ──
  const req = await requestDeployApproval({ authority, action, taskSigningPem, signingKey, tierPem, fetch: d.fetch });
  log(`Approve this deploy with your passkey: ${req.verificationUri}`);
  log(`  code ${req.userCode} · ${o.commit} → ${o.environment}${o.repo ? ` (${o.repo})` : ""}`);
  log(`  action digest ${await actionDigest(action)}`);

  // ── 3. wait ──
  const deployPem = await pollDeployApproval({
    authority,
    deviceCode: req.deviceCode,
    intervalMs: req.interval * 1000,
    deadline: now() + req.expiresIn * 1000,
    fetch: d.fetch,
    sleep: d.sleep,
    now,
  });

  // ── 4. verify, offline, against the pinned root ──
  const v = await verifyDeployApproval({ rootPem, tierPem, taskSigningPem, deployPem, action, at: new Date(now()) });
  if (!v.ok) return { ok: false, reason: `the approval did not verify: ${v.reason}` };

  // ── 5. spend, and keep the evidence ──
  const dir = join(o.evidenceDir, "deploy-approvals", o.environment);
  const record = { at: new Date(now()).toISOString(), commit: o.commit, environment: o.environment, repo: o.repo ?? null, serial: v.serial };
  if (!spendDeploySerial(join(dir, "spent"), v.serial, record)) {
    return { ok: false, reason: `deploy approval ${v.serial} was already used` };
  }
  writeFileSync(join(dir, `${o.commit}.${v.serial}.pem`), deployPem);
  log(`OK: deploy ${o.commit} to ${o.environment} approved (deploy/1 serial ${v.serial}), verified against the pinned root`);
  return { ok: true, mode: "approved", serial: v.serial };
}

function args(argv: string[]) {
  const out: Record<string, string> = {};
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i]!;
    if (!tok.startsWith("--")) continue;
    const eq = tok.indexOf("=");
    if (eq > 2) out[tok.slice(2, eq)] = tok.slice(eq + 1);
    else out[tok.slice(2)] = argv[i + 1] ?? "";
  }
  return out;
}

if (import.meta.url === `file://${resolve(process.argv[1] ?? "")}`) {
  const a = args(process.argv.slice(2));
  runDeployGate({
    environment: a.environment ?? "",
    commit: a.commit ?? "",
    repo: a.repo || undefined,
    allowUnapproved: a["allow-unapproved"] || undefined,
    tierDir: a["tier-dir"] || join(homedir(), ".notme", "tier"),
    evidenceDir: a["evidence-dir"] || process.env.NOTME_EVIDENCE_DIR || join(process.cwd(), ".release-evidence"),
  })
    .then((r) => {
      if (!r.ok) {
        console.error(`deploy-approval: REFUSED — ${r.reason}`);
        process.exit(1);
      }
    })
    .catch((e) => {
      console.error(`deploy-approval: REFUSED — ${(e as Error).message}`);
      process.exit(1);
    });
}
