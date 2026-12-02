/**
 * step-up.ts — step-up presence certificates (ADR-024, notme-d92ba1).
 *
 * "Touch your key before this action" as a credential a third party can
 * check with nothing but the notme root. notme verifies a WebAuthn assertion
 * whose challenge is the ACTION's digest (D2), then mints a short-lived
 * `step-up/1` certificate for the requesting task's signing key (D3) that
 * names the action in `.1.9` and the approver in `.1.11` (D4). A verifier
 * presented with the task certificate, the step-up certificate and the
 * action runs `checkStepUp` (D7) after verifying both chains and epochs.
 *
 * The raw assertion is not the proof: only notme holds the credential key,
 * so notme is the assertion's verifier of record and the certificate is the
 * portable result.
 */
import { Extension, X509Certificate, X509CertificateGenerator } from "@peculiar/x509";
import { Encoder } from "cbor-x";
import {
  BASIC_CONSTRAINTS_LEAF,
  OID_APPROVAL,
  OID_AUTH_METHOD,
  OID_CRITERIA,
  OID_EPOCH,
  OID_ISSUANCE_TIME,
  OID_PEER_BINDING,
  OID_PRINCIPAL_KIND,
  OID_SCOPES,
  OID_SUBJECT,
  OID_TASK_SCOPE,
  SIGNING_KEY_USAGE,
  certTaskScope,
  derInteger,
  derScopeSequence,
  derTlv,
  derUtf8String,
} from "./cert-authority";
import { checkCriteria, criteriaId, encodeCriteria, readCriteria } from "./criteria";
import { ED25519 } from "./platform";

// ── The action (D2) ──────────────────────────────────────────────────────

export interface StepUpAction {
  /** What is being approved, e.g. "deploy" or "accept". */
  type: string;
  /** Its parameters, e.g. { commit, env }. Strings only, so the bytes are unambiguous. */
  params: Record<string, string>;
  /** The requesting task's `.1.9` task id (path). */
  taskId: string;
  /** SHA-256 of the requesting task signing certificate's SubjectPublicKeyInfo. */
  requesterSpkiSha256: Uint8Array;
  /** The requester's nonce: two identical actions get two approvals. */
  nonce: Uint8Array;
}

const CHALLENGE_DOMAIN = "notme-step-up-v1:";

// Same options as revocation.ts's canonical encoder (ADR-010): Map keeps
// integer keys, plain CBOR, byte strings as major type 2.
const cbor = new Encoder({ mapsAsObjects: false, useRecords: false, tagUint8Array: false });

/** RFC 8949 §4.2 order for text keys: shorter first, then bytewise. */
function canonicalTextOrder(a: string, b: string): number {
  const ab = new TextEncoder().encode(a);
  const bb = new TextEncoder().encode(b);
  if (ab.length !== bb.length) return ab.length - bb.length;
  for (let i = 0; i < ab.length; i++) if (ab[i] !== bb[i]) return ab[i]! - bb[i]!;
  return 0;
}

/**
 * The action's canonical bytes: deterministic CBOR (RFC 8949 §4.2) of
 * `{1: type, 2: {params, sorted}, 3: taskId, 4: requesterSpkiSha256, 5: nonce}`.
 * The cross-language contract: signet recomputes these bytes.
 */
export function actionCanonical(a: StepUpAction): Uint8Array {
  if (a.requesterSpkiSha256.length !== 32) throw new Error("requesterSpkiSha256 must be 32 bytes");
  if (a.nonce.length < 16) throw new Error("nonce must be at least 16 bytes");
  const params = new Map(Object.keys(a.params).sort(canonicalTextOrder).map((k) => [k, a.params[k]!]));
  for (const v of params.values()) if (typeof v !== "string") throw new Error("action params must be strings");
  const m = new Map<number, unknown>([
    [1, a.type],
    [2, params],
    [3, a.taskId],
    [4, new Uint8Array(a.requesterSpkiSha256)],
    [5, new Uint8Array(a.nonce)],
  ]);
  return new Uint8Array(cbor.encode(m));
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(b)));

/** SHA-256(canonical) as hex: the step-up certificate's `.1.9` goal hash. */
export async function actionDigest(a: StepUpAction): Promise<string> {
  return hex(await sha256(actionCanonical(a)));
}

/** The WebAuthn challenge: SHA-256("notme-step-up-v1:" ‖ canonical). One tap, one action. */
export async function stepUpChallenge(a: StepUpAction): Promise<Uint8Array> {
  const c = actionCanonical(a);
  const prefix = new TextEncoder().encode(CHALLENGE_DOMAIN);
  const msg = new Uint8Array(prefix.length + c.length);
  msg.set(prefix, 0);
  msg.set(c, prefix.length);
  return sha256(msg);
}

// ── .1.11 approval (D4) ──────────────────────────────────────────────────

export type PresenceMethod = "passkey-uv" | "passkey-up";
const METHODS: ReadonlySet<string> = new Set(["passkey-uv", "passkey-up"]);

export interface Approval {
  /** Principal id of the human who approved. */
  approver: string;
  method: PresenceMethod;
  /** When the assertion verified (whole seconds). */
  assertedAt: Date;
}

function generalizedTime(d: Date): string {
  return d.toISOString().replace(/[-:T]/g, "").replace(/\.\d{3}Z$/, "Z");
}

/** DER `SEQUENCE { UTF8String approver, UTF8String method, GeneralizedTime assertedAt }`. */
export function encodeApproval(a: Approval): Uint8Array {
  if (!a.approver) throw new Error("approver required");
  if (!METHODS.has(a.method)) throw new Error(`unknown presence method ${a.method}`);
  const time = derTlv(0x18, new TextEncoder().encode(generalizedTime(a.assertedAt)));
  return derTlv(0x30, new Uint8Array([...derUtf8String(a.approver), ...derUtf8String(a.method), ...time]));
}

type ExtensionSource = { getExtension(oid: string): { value: ArrayBuffer } | null };

/** One short- or long-form TLV inside [at, limit), or null. */
function tlv(der: Uint8Array, at: number, limit: number): { tag: number; start: number; end: number } | null {
  if (at + 2 > limit) return null;
  const tag = der[at]!;
  let len = der[at + 1]!;
  let start = at + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 2 || start + n > limit) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + der[start + i]!;
    start += n;
  }
  const end = start + len;
  return end > limit ? null : { tag, start, end };
}

/** Read `.1.11`. Malformed input is reported, never thrown. */
export function readApproval(
  cert: ExtensionSource,
): { present: false } | { present: true; ok: true; approval: Approval } | { present: true; ok: false; reason: string } {
  const ext = cert.getExtension(OID_APPROVAL);
  if (!ext) return { present: false };
  const bad = { present: true as const, ok: false as const, reason: "malformed approval" };
  try {
    const der = new Uint8Array(ext.value);
    const seq = tlv(der, 0, der.length);
    if (!seq || seq.tag !== 0x30 || seq.end !== der.length) return bad;
    const a = tlv(der, seq.start, seq.end);
    const m = a && tlv(der, a.end, seq.end);
    const t = m && tlv(der, m.end, seq.end);
    if (!a || !m || !t || a.tag !== 0x0c || m.tag !== 0x0c || t.tag !== 0x18 || t.end !== seq.end) return bad;
    const text = (x: { start: number; end: number }) =>
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(der.subarray(x.start, x.end));
    const approver = text(a);
    const method = text(m);
    const gt = text(t);
    const g = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(gt);
    if (!approver || !METHODS.has(method) || !g) return bad;
    const assertedAt = new Date(`${g[1]}-${g[2]}-${g[3]}T${g[4]}:${g[5]}:${g[6]}Z`);
    if (Number.isNaN(assertedAt.getTime()) || generalizedTime(assertedAt) !== gt) return bad;
    return { present: true, ok: true, approval: { approver, method: method as PresenceMethod, assertedAt } };
  } catch {
    return bad;
  }
}

/**
 * A certificate's `.1.1` subject id (UTF8String), or null. For a tier this is
 * the principal it was issued to — the human whose machine it is, and so the
 * only person who may approve a step-up for one of its tasks (D9). Strict:
 * anything but exactly one UTF8String is null, never a best-effort guess.
 */
export function certSubjectId(cert: ExtensionSource): string | null {
  const ext = cert.getExtension(OID_SUBJECT);
  if (!ext) return null;
  const der = new Uint8Array(ext.value);
  const t = tlv(der, 0, der.length);
  if (!t || t.tag !== 0x0c || t.end !== der.length) return null;
  try {
    const v = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(der.subarray(t.start, t.end));
    return v.length > 0 ? v : null;
  } catch {
    return null;
  }
}

// ── Minting (D1, D3) ─────────────────────────────────────────────────────

const STEP_UP = { name: "step-up", version: 1 } as const;
const DEPLOY = { name: "deploy", version: 1 } as const;
const STEP_UP_TTL_MS = 300_000;

/** The action type `deploy/1` certifies (mint-path spec §6; ADR-024 D4). */
export const DEPLOY_ACTION_TYPE = "deploy";

/**
 * The criteria a step-up certificate for this action type carries: `deploy/1`
 * for a deploy, `step-up/1` for anything else. A verifier guarding a deploy
 * asks for `deploy/1` and so refuses a generic step-up, and the reverse.
 */
export function stepUpCriteriaFor(type: string): "deploy/1" | "step-up/1" {
  return type === DEPLOY_ACTION_TYPE ? "deploy/1" : "step-up/1";
}

/**
 * ADR-024 D6's interim policy, until sigpol carries one: a deploy needs a
 * user-verified approval no older than 300 s.
 */
export const DEPLOY_POLICY: StepUpPolicy = { method: "passkey-uv", maxAgeS: 300 };

const DEPLOY_COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const DEPLOY_ENVIRONMENT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const DEPLOY_REPO = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/;

/**
 * What is wrong with a deploy's params, or null. Exactly `commit` (a full
 * lowercase SHA-1 or SHA-256 object id: an abbreviation names whatever it
 * later collides with), `environment`, and optionally `repo` ("owner/name").
 * Nothing else: an extra key would be shown to the approver and signed over,
 * but no verifier would know what it meant.
 */
export function deployParamsProblem(params: Record<string, string>): string | null {
  for (const k of Object.keys(params)) {
    if (k !== "commit" && k !== "environment" && k !== "repo") return `a deploy takes commit, environment and repo; not ${JSON.stringify(k.slice(0, 64))}`;
  }
  if (typeof params.commit !== "string" || !DEPLOY_COMMIT.test(params.commit)) {
    return "a deploy's commit must be a full lowercase 40- or 64-character hex object id";
  }
  if (typeof params.environment !== "string" || !DEPLOY_ENVIRONMENT.test(params.environment)) {
    return "a deploy's environment must be 1-64 characters of letters, digits, '.', '_' and '-'";
  }
  if (params.repo !== undefined && !DEPLOY_REPO.test(params.repo)) return "a deploy's repo must be owner/name";
  return null;
}

/**
 * Mint a `step-up/1` certificate for the task signing certificate
 * `taskSigningCertPem`, signed by the authority root. The caller has
 * VERIFIED the WebAuthn assertion over `stepUpChallenge(action)`; this
 * function refuses an action that does not name this task and this key.
 */
export async function mintStepUpCert(
  rootPrivateKey: CryptoKey,
  taskSigningCertPem: string,
  opts: {
    action: StepUpAction;
    approval: Approval;
    epoch: number;
    issuerName?: string;
    ttlMs?: number;
    /**
     * Serial and validity fixed in advance, so a CT precertificate and its
     * final certificate differ only in the CT extension (the online mint,
     * D9). Overrides `ttlMs`; a pin longer than step-up/1 allows is refused
     * by the self-check below, never clamped.
     */
    pin?: { serial: string; notBefore: Date; notAfter: Date };
    /** The CT poison or SCT list, from the online mint's #mintLogged. */
    extraExtensions?: Extension[];
  },
): Promise<string> {
  if (opts.action.type === DEPLOY_ACTION_TYPE) {
    const problem = deployParamsProblem(opts.action.params);
    if (problem) throw new Error(problem);
  }
  const task = new X509Certificate(taskSigningCertPem);
  const scope = certTaskScope(task);
  if (!scope) throw new Error("not a task certificate: no .1.9 task scope");
  if (opts.action.taskId !== scope.task) {
    throw new Error(`action names task ${JSON.stringify(opts.action.taskId)}, the certificate is task ${JSON.stringify(scope.task)}`);
  }
  const spki = new Uint8Array(task.publicKey.rawData);
  if (hex(await sha256(spki)) !== hex(opts.action.requesterSpkiSha256)) {
    throw new Error("action names a different requester key than the task certificate's");
  }
  const ttlMs = Math.min(opts.ttlMs ?? STEP_UP_TTL_MS, STEP_UP_TTL_MS);
  const now = opts.pin?.notBefore ?? new Date(Math.floor(Date.now() / 1000) * 1000);
  const notAfter = opts.pin?.notAfter ?? new Date(now.getTime() + ttlMs);
  const subjectExt = task.getExtension(OID_SUBJECT);
  const subject = subjectExt ? new TextDecoder().decode(new Uint8Array(subjectExt.value).subarray(2)) : scope.task;
  const san = task.getExtension("2.5.29.17");
  const binding = task.getExtension(OID_PEER_BINDING);
  const serial = crypto.getRandomValues(new Uint8Array(16));
  serial[0]! &= 0x7f;
  const serialHex = opts.pin?.serial ?? hex(serial);

  const cert = await X509CertificateGenerator.create({
    subject: task.subject,
    issuer: opts.issuerName ?? "CN=signet-authority,O=notme",
    notBefore: now,
    notAfter,
    signingAlgorithm: ED25519,
    publicKey: await task.publicKey.export(),
    signingKey: rootPrivateKey,
    serialNumber: serialHex,
    extensions: [
      BASIC_CONSTRAINTS_LEAF,
      SIGNING_KEY_USAGE,
      new Extension(OID_SUBJECT, false, derUtf8String(subject)),
      new Extension(OID_ISSUANCE_TIME, false, derUtf8String(now.toISOString())),
      new Extension(OID_SCOPES, false, derScopeSequence(["bridgeCert"])),
      new Extension(OID_EPOCH, false, derInteger(opts.epoch)),
      new Extension(OID_AUTH_METHOD, false, derUtf8String(opts.approval.method)),
      ...(binding ? [new Extension(OID_PEER_BINDING, false, new Uint8Array(binding.value))] : []),
      new Extension(OID_PRINCIPAL_KIND, false, derUtf8String("agent")),
      ...(san ? [new Extension("2.5.29.17", true, new Uint8Array(san.value))] : []),
      new Extension(OID_TASK_SCOPE, false, derTaskScopeBytes(scope.task, await actionDigest(opts.action))),
      new Extension(OID_CRITERIA, false, encodeCriteria([opts.action.type === DEPLOY_ACTION_TYPE ? DEPLOY : STEP_UP])),
      new Extension(OID_APPROVAL, false, encodeApproval(opts.approval)),
      ...(opts.extraExtensions ?? []),
    ],
  });

  // The producer never hands out a certificate its own verifier refuses.
  const verdict = checkCriteria(null, cert);
  if (!verdict.ok) throw new Error(verdict.reason);
  return cert.toString("pem");
}

// ── The online request (D9) ──────────────────────────────────────────────

/** Domain label for the requester's proof: never a bare challenge signature. */
const REQUEST_DOMAIN = "notme/step-up-request/v1\0";

/**
 * What the requesting task signs with its key to file a request:
 * `"notme/step-up-request/v1\0" ‖ stepUpChallenge(action)`. The label keeps
 * the proof from being any other notme signature (ADR-016), and covering the
 * challenge binds it to this exact action.
 */
export async function stepUpRequestSigningInput(a: StepUpAction): Promise<Uint8Array> {
  const label = new TextEncoder().encode(REQUEST_DOMAIN);
  const challenge = await stepUpChallenge(a);
  const out = new Uint8Array(label.length + challenge.length);
  out.set(label);
  out.set(challenge, label.length);
  return out;
}

const ACTION_TYPE = /^[a-z][a-z0-9-]{0,31}$/;
const MAX_PARAMS = 16;
const MAX_PARAM_KEY = 64;
const MAX_PARAM_VALUE = 256;
const NONCE_MIN = 16;
const NONCE_MAX = 64;

export type StepUpActionInput =
  | { ok: true; type: string; params: Record<string, string>; nonce: Uint8Array }
  | { ok: false; reason: string };

/**
 * The requester's half of an action from a request body: `type`, `params`
 * and a base64url `nonce`. The task id and key hash are NOT taken from the
 * body; the route fills them from the verified task certificate. Bounded, so
 * an approval page and a stored row stay small. Refuses, never throws.
 */
export function parseStepUpActionInput(v: unknown): StepUpActionInput {
  const no = (reason: string): StepUpActionInput => ({ ok: false, reason });
  if (typeof v !== "object" || v === null || Array.isArray(v)) return no("action must be an object");
  const o = v as Record<string, unknown>;
  if (typeof o.type !== "string" || !ACTION_TYPE.test(o.type)) {
    return no("action.type must be 1-32 characters of a-z, 0-9 and '-', starting with a letter");
  }
  if (typeof o.params !== "object" || o.params === null || Array.isArray(o.params)) {
    return no("action.params must be an object of strings");
  }
  const entries = Object.entries(o.params as Record<string, unknown>);
  if (entries.length > MAX_PARAMS) return no(`action.params allows at most ${MAX_PARAMS} entries`);
  const params: Record<string, string> = {};
  for (const [k, val] of entries) {
    if (k.length === 0 || k.length > MAX_PARAM_KEY) return no(`action.params keys must be 1-${MAX_PARAM_KEY} characters`);
    if (typeof val !== "string") return no("action.params values must be strings");
    if (val.length > MAX_PARAM_VALUE) return no(`action.params values allow at most ${MAX_PARAM_VALUE} characters`);
    params[k] = val;
  }
  if (typeof o.nonce !== "string" || !/^[A-Za-z0-9_-]+$/.test(o.nonce)) return no("action.nonce must be base64url");
  let nonce: Uint8Array;
  try {
    const b64 = o.nonce.replace(/-/g, "+").replace(/_/g, "/");
    nonce = Uint8Array.from(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)), (c) => c.charCodeAt(0));
  } catch {
    return no("action.nonce must be base64url");
  }
  if (nonce.length < NONCE_MIN || nonce.length > NONCE_MAX) {
    return no(`action.nonce must be ${NONCE_MIN}-${NONCE_MAX} bytes`);
  }
  if (o.type === DEPLOY_ACTION_TYPE) {
    const problem = deployParamsProblem(params);
    if (problem) return no(problem);
  }
  return { ok: true, type: o.type, params, nonce };
}

/** `.1.9`: SEQUENCE { UTF8String task, OCTET STRING goalHash } (cert-authority.ts's layout). */
function derTaskScopeBytes(task: string, goalHashHex: string): Uint8Array {
  const hash = new Uint8Array(goalHashHex.match(/../g)!.map((h) => parseInt(h, 16)));
  return derTlv(0x30, new Uint8Array([...derUtf8String(task), ...derTlv(0x04, hash)]));
}

// ── Verifying (D7) ───────────────────────────────────────────────────────

export interface StepUpPolicy {
  /** The weakest method accepted; passkey-uv also satisfies passkey-up. */
  method: PresenceMethod;
  /** Seconds after assertedAt the approval still covers. */
  maxAgeS: number;
}

export type StepUpVerdict = { ok: true } | { ok: false; reason: string };

/**
 * D7 steps 2-4. The caller has already chained BOTH certificates to the
 * notme root and checked their epochs, as for any notme certificate. `at`
 * is the action's time.
 */
export async function checkStepUp(
  taskCert: X509Certificate,
  stepUp: X509Certificate,
  action: StepUpAction,
  policy: StepUpPolicy,
  at: Date,
): Promise<StepUpVerdict> {
  const refuse = (reason: string): StepUpVerdict => ({ ok: false, reason });

  const c = checkCriteria(null, stepUp);
  if (!c.ok) return refuse(c.reason);
  const crit = readCriteria(stepUp);
  const expected = stepUpCriteriaFor(action.type);
  if (!crit.present || !crit.ok || criteriaId(crit.list[0]!) !== expected) return refuse(`not a ${expected} certificate`);

  const taskSpki = new Uint8Array(taskCert.publicKey.rawData);
  if (hex(taskSpki) !== hex(new Uint8Array(stepUp.publicKey.rawData))) return refuse("step-up certifies a different key");
  if (hex(await sha256(taskSpki)) !== hex(action.requesterSpkiSha256)) return refuse("action names a different requester key");

  const taskScope = certTaskScope(taskCert);
  const stepScope = certTaskScope(stepUp);
  if (!taskScope || !stepScope) return refuse("missing .1.9 task scope");
  if (taskScope.task !== stepScope.task || action.taskId !== taskScope.task) return refuse("step-up is for a different task");
  if (stepScope.goalHash !== (await actionDigest(action))) return refuse("step-up approves a different action");

  const r = readApproval(stepUp);
  if (!r.present) return refuse("step-up carries no approval (.1.11)");
  if (!r.ok) return refuse(r.reason);
  if (policy.method === "passkey-uv" && r.approval.method !== "passkey-uv") {
    return refuse(`policy requires passkey-uv, approval was ${r.approval.method}`);
  }
  if (r.approval.assertedAt.getTime() + policy.maxAgeS * 1000 < at.getTime()) return refuse("approval is older than policy allows");
  if (at.getTime() < stepUp.notBefore.getTime() || at.getTime() > stepUp.notAfter.getTime()) {
    return refuse("action time is outside the step-up certificate's validity");
  }
  return { ok: true };
}

/**
 * A verifier's whole check for a guarded deploy (D7 steps 2-4 under D6's
 * interim policy): the action is a well-formed deploy, the certificate is
 * `deploy/1`, and the approval is user-verified and at most 300 s old at
 * `at`. As with checkStepUp, chains and epochs are the caller's.
 */
export async function checkDeploy(
  taskCert: X509Certificate,
  deployCert: X509Certificate,
  action: StepUpAction,
  at: Date,
): Promise<StepUpVerdict> {
  if (action.type !== DEPLOY_ACTION_TYPE) return { ok: false, reason: "not a deploy action" };
  const problem = deployParamsProblem(action.params);
  if (problem) return { ok: false, reason: problem };
  return checkStepUp(taskCert, deployCert, action, DEPLOY_POLICY, at);
}
