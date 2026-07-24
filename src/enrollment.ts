import { KeyObject, createHash, sign } from "node:crypto";
import { rawEd25519PublicKey } from "./passport.js";

export const EnrollmentChallengePath = "/v1/public/enrollment/challenges";
export const EnrollmentSubmissionPath = "/v1/public/enrollment/submissions";
export const EnrollmentStatusPath = "/v1/public/enrollment/status/";
export const EnrollmentRotationChallengePath = "/v1/public/enrollment/rotation/challenges";
export const EnrollmentRotationSubmissionPath = "/v1/public/enrollment/rotation/submissions";
export const EnrollmentPoPDomain = "trustplane-enrollment-pop-v1";
export const EnrollmentKeyRotationTranscriptVersion = "trustplane-enrollment-key-rotation-v1";

export interface EnrollmentChallenge {
  challenge_id: string;
  nonce: string;
  enrollment_policy_ref: string;
  source_kind: string;
  source_revision_id: string;
  proof_mode?: string;
  required_proof_encoding: string;
  expected_audience?: string;
  poll_capability: string;
  expires_at: string;
}

export interface EnrollmentProof {
  encoding: string;
  value: unknown;
}

export interface EnrollmentKeyRotationChallenge extends EnrollmentChallenge {
  old_key_id: string;
  old_key_fingerprint_sha256: string;
  target_distribution_target_id: string;
  transcript_version: string;
  issued_at: string;
  client_id: string;
  auth_fleet_id: string;
  auth_site_id: string;
}

export type EnrollmentProofProvider = (challenge: EnrollmentChallenge) => EnrollmentProof | Promise<EnrollmentProof>;

export interface EnrollmentOptions {
  controlURL: string;
  enrollmentPolicyRef: string;
  provider: string;
  privateKey: KeyObject;
  proofProvider: EnrollmentProofProvider;
  waitForActivation?: boolean;
  noWaitForActivation?: boolean;
  pollIntervalMs?: number;
  timeoutMs?: number;
  submitAttempts?: number;
  clientMetadata?: Record<string, unknown>;
  signal?: AbortSignal;
}

export interface KeyRotationOptions {
  controlURL: string;
  enrollmentPolicyRef: string;
  provider: string;
  oldKeyId: string;
  oldPrivateKey: KeyObject;
  newPrivateKey: KeyObject;
  proofProvider: EnrollmentProofProvider;
  waitForActivation?: boolean;
  noWaitForActivation?: boolean;
  pollIntervalMs?: number;
  timeoutMs?: number;
  submitAttempts?: number;
  clientMetadata?: Record<string, unknown>;
  signal?: AbortSignal;
  /** Receives sensitive resume material after submission and before polling. Persist it only in protected state. */
  onRotationSubmitted?: (resume: RotationResume) => void | Promise<void>;
}

/** Sensitive resume material. Do not log, serialize into item output, or expose to browser code. */
export interface RotationResume {
  version: 1;
  requestId: string;
  pollCapability: string;
  expiresAt: string;
}

export interface EnrollmentResult {
  requestId: string;
  status: string;
  decisionStatus: string;
  runtimeActivationStatus: string;
  activationStatus: string;
  keyId: string;
  keyFingerprint: string;
  expiresAt: string;
  targetConfigurationVersion: number;
}

export interface EnrollmentClientOptions { fetch?: typeof globalThis.fetch; }

interface EnrollmentStatus {
  request_id?: string;
  id?: string;
  status?: string;
  state?: string;
  decision_status?: string;
  runtime_activation_status?: string;
  activation_status?: string;
  created_key_id?: string;
  key_fingerprint?: string;
  key_expires_at?: string;
  target_configuration_version?: number;
}

export class EnrollmentError extends Error {
  readonly code: string;
  readonly statusCode: number;
  readonly retryAfterMs: number;
  constructor(code: string, statusCode = 0, retryAfterMs = 0) {
    super(code); this.name = "EnrollmentError"; this.code = code; this.statusCode = statusCode; this.retryAfterMs = retryAfterMs;
  }
}

export class EnrollmentClient {
  private readonly fetcher: typeof globalThis.fetch;
  constructor(options: EnrollmentClientOptions = {}) { this.fetcher = options.fetch ?? globalThis.fetch; }

  async enroll(input: EnrollmentOptions): Promise<EnrollmentResult> {
    const base = enrollmentBaseURL(input.controlURL);
    if (!exact(input.enrollmentPolicyRef)) throw new EnrollmentError("control_url_and_policy_required");
    if (input.privateKey.type !== "private" || input.privateKey.asymmetricKeyType !== "ed25519") throw new EnrollmentError("invalid_private_key_type");
    const provider = input.provider.trim().toLowerCase();
    if (expectedProofEncoding(provider) === "" && provider !== "azure_instance_identity") throw new EnrollmentError("unsupported_enrollment_provider");
    const timeoutMs = input.timeoutMs ?? 300_000;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new EnrollmentError("invalid_enrollment_timeout");
    const pollIntervalMs = input.pollIntervalMs ?? 2_000;
    if (!Number.isFinite(pollIntervalMs) || pollIntervalMs <= 0) throw new EnrollmentError("invalid_enrollment_poll_interval");
    const timeoutController = new AbortController();
    const timer = setTimeout(() => timeoutController.abort(), timeoutMs);
    const signal = combineSignals(input.signal, timeoutController.signal);
    const publicKey = rawEd25519PublicKey(input.privateKey);
    try {
      const challengeBody: Record<string, unknown> = {
        enrollment_policy_ref: input.enrollmentPolicyRef,
        public_key_b64url: publicKey.toString("base64url")
      };
      if (input.clientMetadata !== undefined) challengeBody.client_metadata = input.clientMetadata;
      const challenge = await this.json<EnrollmentChallenge>(base, EnrollmentChallengePath, { method: "POST", body: JSON.stringify(challengeBody), signal });
      validateChallenge(challenge, input.enrollmentPolicyRef, provider);
      const proof = await input.proofProvider(challenge);
      if (proof.encoding !== challenge.required_proof_encoding || proof.value === undefined || proof.value === null) throw new EnrollmentError("enrollment_required_proof_encoding_mismatch");
      const popSignature = sign(null, enrollmentPoPTranscript(challenge.challenge_id, challenge.nonce, input.enrollmentPolicyRef, publicKey), input.privateKey).toString("base64url");
      const submission = JSON.stringify({
        challenge_id: challenge.challenge_id, nonce: challenge.nonce, proof: proof.value,
        proof_encoding: proof.encoding, pop_signature_b64url: popSignature
      });
      const attempts = input.submitAttempts ?? 2;
      if (!Number.isInteger(attempts) || attempts < 1 || attempts > 5) throw new EnrollmentError("invalid_enrollment_submit_attempts");
      let status: EnrollmentStatus | undefined;
      for (let attempt = 0; attempt < attempts; attempt++) {
        try {
          status = await this.json<EnrollmentStatus>(base, EnrollmentSubmissionPath, { method: "POST", body: submission, signal });
          break;
        } catch (error) {
          if (!retryable(error) || attempt + 1 === attempts) throw error;
          await delay((attempt + 1) * 100, signal);
        }
      }
      if (status === undefined) throw new EnrollmentError("control_unavailable");
      status = normalizeStatus(status);
      const requestId = first(status.request_id, status.id);
      if (requestId === "") throw new EnrollmentError("malformed_enrollment_submission");
      const shouldWait = input.waitForActivation === true || input.noWaitForActivation !== true;
      if (shouldWait && !terminal(status)) {
        try { status = await this.poll(base, requestId, challenge.poll_capability, pollIntervalMs, signal); }
        catch (error) {
          if (!timeoutController.signal.aborted) throw error;
          status = normalizeStatus({ request_id: requestId, status: "pending", runtime_activation_status: "pending" });
        }
      }
      const result = resultFromStatus(requestId, status);
      if (failed(result)) throw new EnrollmentError(result.status);
      return result;
    } catch (error) {
      if (timeoutController.signal.aborted) throw new EnrollmentError("enrollment_timeout");
      throw error;
    } finally { clearTimeout(timer); }
  }

  // Rotate never falls back to enroll. A provider proof alone is not an
  // authorization to introduce a new public key when the predecessor is lost.
  async rotate(input: KeyRotationOptions): Promise<EnrollmentResult> {
    const base = enrollmentBaseURL(input.controlURL);
    if (!exact(input.enrollmentPolicyRef) || !exact(input.oldKeyId)) throw new EnrollmentError("invalid_rotation_request");
    for (const key of [input.oldPrivateKey, input.newPrivateKey]) if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") throw new EnrollmentError("invalid_rotation_key_or_proof_provider");
    const provider = input.provider.trim().toLowerCase();
    if (expectedProofEncoding(provider) === "" && provider !== "azure_instance_identity") throw new EnrollmentError("unsupported_enrollment_provider");
    const timeoutMs = input.timeoutMs ?? 300_000;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new EnrollmentError("invalid_enrollment_timeout");
    const pollIntervalMs = input.pollIntervalMs ?? 2_000;
    if (!Number.isFinite(pollIntervalMs) || pollIntervalMs <= 0) throw new EnrollmentError("invalid_enrollment_poll_interval");
    const controller = new AbortController(); const timer = setTimeout(() => controller.abort(), timeoutMs); const signal = combineSignals(input.signal, controller.signal);
    const newPublicKey = rawEd25519PublicKey(input.newPrivateKey);
    try {
      const challengeBody: Record<string, unknown> = { enrollment_policy_ref: input.enrollmentPolicyRef, public_key_b64url: newPublicKey.toString("base64url"), old_key_id: input.oldKeyId };
      if (input.clientMetadata !== undefined) challengeBody.client_metadata = input.clientMetadata;
		const challenge = await this.json<EnrollmentKeyRotationChallenge>(base, EnrollmentRotationChallengePath, { method: "POST", body: JSON.stringify(challengeBody), signal });
		validateRotationChallenge(challenge, input.enrollmentPolicyRef, input.oldKeyId, provider);
		if (publicKeyFingerprint(rawEd25519PublicKey(input.oldPrivateKey).toString("base64url")) !== challenge.old_key_fingerprint_sha256) throw new EnrollmentError("rotation_old_key_fingerprint_mismatch");
      const proof = await input.proofProvider(challenge);
      if (proof.encoding !== challenge.required_proof_encoding || proof.value === undefined || proof.value === null) throw new EnrollmentError("enrollment_required_proof_encoding_mismatch");
      const proofDigest = rotationProofDigest(proof);
      validateRotationTime(challenge.issued_at); validateRotationTime(challenge.expires_at);
		const oldSignature = sign(null, enrollmentKeyRotationTranscript(challenge, newPublicKey.toString("base64url"), challenge.issued_at, challenge.expires_at, proofDigest), input.oldPrivateKey).toString("base64url");
      const pop = sign(null, enrollmentPoPTranscript(challenge.challenge_id, challenge.nonce, input.enrollmentPolicyRef, newPublicKey), input.newPrivateKey).toString("base64url");
      const payload = JSON.stringify({ challenge_id: challenge.challenge_id, nonce: challenge.nonce, proof: proof.value, proof_encoding: proof.encoding, pop_signature_b64url: pop, old_key_id: input.oldKeyId, old_key_signature_b64url: oldSignature });
      const attempts = input.submitAttempts ?? 2;
      if (!Number.isInteger(attempts) || attempts < 1 || attempts > 5) throw new EnrollmentError("invalid_enrollment_submit_attempts");
      let status: EnrollmentStatus | undefined;
      for (let attempt = 0; attempt < attempts; attempt++) {
        try { status = await this.json<EnrollmentStatus>(base, EnrollmentRotationSubmissionPath, { method: "POST", body: payload, signal }); break; }
        catch (error) { if (!retryable(error) || attempt + 1 === attempts) throw error; await delay((attempt + 1) * 100, signal); }
      }
      if (status === undefined) throw new EnrollmentError("control_unavailable");
      status = normalizeStatus(status); const requestId = first(status.request_id, status.id); if (requestId === "") throw new EnrollmentError("malformed_enrollment_submission");
      await input.onRotationSubmitted?.({ version: 1, requestId, pollCapability: challenge.poll_capability, expiresAt: challenge.expires_at });
      const shouldWait = input.waitForActivation === true || input.noWaitForActivation !== true;
      if (shouldWait && !terminal(status)) status = await this.poll(base, requestId, challenge.poll_capability, pollIntervalMs, signal);
      const result = resultFromStatus(requestId, status); if (result.status === "active" && (result.keyId === "" || result.keyFingerprint !== publicKeyFingerprint(newPublicKey.toString("base64url")) || status.runtime_activation_status !== "active" || status.activation_status !== "active")) throw new EnrollmentError("rotation_response_key_fingerprint_mismatch"); if (failed(result)) throw new EnrollmentError(result.status); return result;
    } catch (error) { if (controller.signal.aborted) throw new EnrollmentError("enrollment_timeout"); throw error; } finally { clearTimeout(timer); }
  }

  /** Poll a previously submitted rotation before requesting any new challenge. */
  async rotationStatus(controlURL: string, resume: RotationResume, signal?: AbortSignal): Promise<EnrollmentResult> {
    if (resume.version !== 1 || !exact(resume.requestId) || !exact(resume.pollCapability)) throw new EnrollmentError("rotation_resume_invalid");
    const base = enrollmentBaseURL(controlURL);
    const status = normalizeStatus(await this.json<EnrollmentStatus>(base, `${EnrollmentStatusPath}${encodeURIComponent(resume.requestId)}`, { method: "GET", headers: { Authorization: `Bearer ${resume.pollCapability}` }, ...(signal === undefined ? {} : { signal }) }));
    if (status.request_id !== resume.requestId) throw new EnrollmentError("rotation_response_request_mismatch");
    return resultFromStatus(resume.requestId, status);
  }

  private async poll(base: URL, requestId: string, capability: string, intervalMs: number, signal: AbortSignal): Promise<EnrollmentStatus> {
    let attempt = 0;
    for (;;) {
      try {
        const status = normalizeStatus(await this.json<EnrollmentStatus>(base, `${EnrollmentStatusPath}${encodeURIComponent(requestId)}`, { method: "GET", headers: { Authorization: `Bearer ${capability}` }, signal }));
        if (terminal(status)) return status;
        attempt = 0;
      } catch (error) {
        if (!(error instanceof EnrollmentError) || error.statusCode !== 429) throw error;
        attempt++;
        const backoff = Math.min(intervalMs * (2 ** Math.max(0, attempt - 1)), 30_000);
        await delay(Math.max(backoff, error.retryAfterMs), signal);
        continue;
      }
      await delay(intervalMs, signal);
    }
  }

  private async json<T>(base: URL, path: string, init: RequestInit): Promise<T> {
    const target = new URL(base); target.pathname = `${target.pathname.replace(/\/$/, "")}${path}`;
    const headers = new Headers(init.headers); headers.set("Accept", "application/json"); if (init.body !== undefined) headers.set("Content-Type", "application/json");
    let response: Response;
    try { response = await this.fetcher(target, { ...init, headers, redirect: "manual" }); }
    catch (error) { if (init.signal?.aborted) throw new EnrollmentError("enrollment_timeout"); throw new EnrollmentError("control_unavailable"); }
    const raw = await readLimitedResponse(response);
    if (!response.ok) {
      if (response.status === 429) throw new EnrollmentError("enrollment_status_poll_throttled", 429, retryAfterMs(response.headers.get("Retry-After")));
      if (response.status >= 500) throw new EnrollmentError("control_transient_failure", response.status);
      throw new EnrollmentError(safeRemoteCode(raw), response.status);
    }
    try { return JSON.parse(raw) as T; } catch { throw new EnrollmentError("control_response_invalid"); }
  }
}

export function jwtEnrollmentProof(token: string): EnrollmentProof { return { encoding: "jwt_compact", value: token.trim() }; }
export function awsIIDEnrollmentProof(document: Uint8Array, signature: Uint8Array): EnrollmentProof { return { encoding: "aws_iid_base64", value: { document_b64: Buffer.from(document).toString("base64"), signature_b64: Buffer.from(signature).toString("base64") } }; }
export function azureIMDSEnrollmentProof(pkcs7: Uint8Array, computeMetadata: Record<string, unknown>): EnrollmentProof { return { encoding: "azure_imds_attested_document_base64", value: { pkcs7_b64: Buffer.from(pkcs7).toString("base64"), compute_metadata: computeMetadata } }; }
export function enrollmentPoPTranscript(challengeId: string, nonce: string, policyRef: string, publicKey: Uint8Array): Buffer { return Buffer.from(`${EnrollmentPoPDomain}\n${challengeId}\n${nonce}\n${policyRef}\n${Buffer.from(publicKey).toString("base64url")}\n`); }
export function enrollmentKeyRotationTranscript(challenge: EnrollmentKeyRotationChallenge, newPublicKeyB64URL: string, issuedAt: string, expiresAt: string, proofDigestSHA256: string): Buffer {
  return Buffer.from([
    EnrollmentKeyRotationTranscriptVersion, "POST", EnrollmentRotationSubmissionPath, challenge.challenge_id, challenge.nonce,
    challenge.enrollment_policy_ref, challenge.source_revision_id, challenge.client_id, challenge.auth_fleet_id, challenge.auth_site_id,
    challenge.target_distribution_target_id, challenge.old_key_id, challenge.old_key_fingerprint_sha256, newPublicKeyB64URL,
    publicKeyFingerprint(newPublicKeyB64URL), issuedAt, expiresAt, proofDigestSHA256, ""
  ].join("\n"));
}

function validateChallenge(challenge: EnrollmentChallenge, policy: string, provider: string): void {
  for (const value of [challenge.challenge_id, challenge.nonce, challenge.enrollment_policy_ref, challenge.source_kind, challenge.source_revision_id, challenge.required_proof_encoding, challenge.poll_capability]) if (!exact(value)) throw new EnrollmentError("malformed_enrollment_challenge");
  if (challenge.enrollment_policy_ref !== policy || challenge.source_kind !== provider) throw new EnrollmentError("enrollment_provider_source_mismatch");
  if (provider === "azure_instance_identity") {
    if (challenge.proof_mode === "managed_identity_jwt") { if (challenge.required_proof_encoding !== "jwt_compact" || !exact(challenge.expected_audience ?? "")) throw new EnrollmentError("malformed_enrollment_challenge"); }
    else if (challenge.proof_mode === "imds_attested_document") { if (challenge.required_proof_encoding !== "azure_imds_attested_document_base64" || (challenge.expected_audience ?? "") !== "") throw new EnrollmentError("malformed_enrollment_challenge"); }
    else throw new EnrollmentError("unsupported_azure_proof_mode");
  } else if ((challenge.proof_mode ?? "") !== "" || challenge.required_proof_encoding !== expectedProofEncoding(provider)) throw new EnrollmentError("enrollment_required_proof_encoding_mismatch");
}
function validateRotationChallenge(challenge: EnrollmentKeyRotationChallenge, policy: string, oldKeyId: string, provider: string): void {
  validateChallenge(challenge, policy, provider);
  if (challenge.transcript_version !== EnrollmentKeyRotationTranscriptVersion || challenge.old_key_id !== oldKeyId || !validRotationSHA256(challenge.old_key_fingerprint_sha256) || !exact(challenge.target_distribution_target_id) || !exact(challenge.client_id) || !exact(challenge.auth_fleet_id) || !exact(challenge.auth_site_id) || !exact(challenge.issued_at)) throw new EnrollmentError("malformed_rotation_challenge");
}
function validRotationSHA256(value: string): boolean { return /^sha256:[0-9a-f]{64}$/.test(value); }
function publicKeyFingerprint(value: string): string { const decoded = Buffer.from(value, "base64url"); return decoded.byteLength === 32 ? `sha256:${createHash("sha256").update(decoded).digest("hex")}` : ""; }
function validateRotationTime(value: string): void { if (!exact(value) || Number.isNaN(new Date(value).valueOf())) throw new EnrollmentError("malformed_rotation_challenge"); }
function rotationProofDigest(proof: EnrollmentProof): string {
  if (proof.encoding === "jwt_compact" && typeof proof.value === "string" && proof.value !== "") return `sha256:${createHash("sha256").update(proof.value).digest("hex")}`;
  if (proof.encoding === "aws_iid_base64" && typeof proof.value === "object" && proof.value !== null) {
    const p = proof.value as Record<string, unknown>; if (typeof p.document_b64 !== "string" || typeof p.signature_b64 !== "string") throw new EnrollmentError("invalid_rotation_proof");
    const document = Buffer.from(p.document_b64, "base64"); const signature = Buffer.from(p.signature_b64, "base64"); if (document.length===0 || signature.length===0) throw new EnrollmentError("invalid_rotation_proof");
    const encoded = Buffer.concat([lengthPrefixed(document), lengthPrefixed(signature)]); return `sha256:${createHash("sha256").update(encoded).digest("hex")}`;
  }
  if (proof.encoding === "azure_imds_attested_document_base64" && typeof proof.value === "object" && proof.value !== null) { const p=proof.value as Record<string,unknown>; if(typeof p.pkcs7_b64!=="string") throw new EnrollmentError("invalid_rotation_proof"); const pkcs7=Buffer.from(p.pkcs7_b64,"base64"); if(pkcs7.length===0) throw new EnrollmentError("invalid_rotation_proof"); return `sha256:${createHash("sha256").update(pkcs7).digest("hex")}`; }
  throw new EnrollmentError("invalid_rotation_proof");
}
function lengthPrefixed(value: Buffer): Buffer { const length=Buffer.allocUnsafe(4); length.writeUInt32BE(value.length); return Buffer.concat([length,value]); }

function expectedProofEncoding(provider: string): string {
  if (["oidc_jwks", "ci_oidc", "spiffe", "kubernetes_service_account_oidc", "gcp_instance_identity"].includes(provider)) return "jwt_compact";
  return provider === "aws_ec2_iid" ? "aws_iid_base64" : "";
}

function normalizeStatus(status: EnrollmentStatus): EnrollmentStatus {
  const normalized = { ...status, status: first(status.status, status.state).toLowerCase(), decision_status: first(status.decision_status).toLowerCase(), runtime_activation_status: first(status.runtime_activation_status, status.activation_status).toLowerCase() };
  if (normalized.runtime_activation_status === "active") normalized.status = "active";
  else if (normalized.runtime_activation_status === "awaiting_manual_distribution") normalized.status = "awaiting_manual_distribution";
  else if (normalized.status === "") normalized.status = first(normalized.decision_status, "pending");
  return normalized;
}
function terminal(status: EnrollmentStatus): boolean { return ["active", "awaiting_manual_distribution", "failed"].includes(status.runtime_activation_status ?? "") || ["active", "awaiting_manual_distribution", "failed", "denied", "rejected", "expired", "cancelled"].includes(status.status ?? "") || status.decision_status === "rejected"; }
function resultFromStatus(requestId: string, status: EnrollmentStatus): EnrollmentResult { status = normalizeStatus(status); return { requestId, status: status.status ?? "pending", decisionStatus: status.decision_status ?? "", runtimeActivationStatus: status.runtime_activation_status ?? "", activationStatus: status.activation_status ?? "", keyId: status.created_key_id ?? "", keyFingerprint: status.key_fingerprint ?? "", expiresAt: status.key_expires_at ?? "", targetConfigurationVersion: status.target_configuration_version ?? 0 }; }
function failed(result: EnrollmentResult): boolean { return [result.status, result.decisionStatus, result.runtimeActivationStatus].some((value) => ["failed", "denied", "rejected", "expired", "cancelled"].includes(value)); }
function retryable(error: unknown): boolean { return error instanceof EnrollmentError && ["control_unavailable", "control_transient_failure"].includes(error.code); }
function enrollmentBaseURL(raw: string): URL { let parsed: URL; try { parsed = new URL(raw.trim()); } catch { throw new EnrollmentError("invalid_control_url"); } if (parsed.protocol !== "https:" || parsed.username !== "" || parsed.password !== "" || parsed.search !== "" || parsed.hash !== "") throw new EnrollmentError("invalid_control_url"); return parsed; }
function safeRemoteCode(raw: string): string { try { const parsed = JSON.parse(raw) as { code?: unknown; error?: unknown }; for (const value of [parsed.code, parsed.error]) if (typeof value === "string" && /^[a-z0-9_-]{1,96}$/.test(value)) return value; } catch { /* stable fallback */ } return "control_enrollment_failed"; }
function retryAfterMs(value: string | null): number { if (value === null) return 0; const seconds = Number(value); if (Number.isInteger(seconds) && seconds > 0) return Math.min(seconds, 86_400) * 1_000; const when = Date.parse(value); return Number.isFinite(when) ? Math.max(0, when - Date.now()) : 0; }
function first(...values: Array<string | undefined>): string { for (const value of values) if ((value ?? "").trim() !== "") return (value ?? "").trim(); return ""; }
function exact(value: string): boolean { return value !== "" && value.trim() === value; }
async function readLimitedResponse(response: Response): Promise<string> {
  if (response.body === null) return "";
  const reader = response.body.getReader(); const chunks: Uint8Array[] = []; let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 1_048_576) { await reader.cancel(); throw new EnrollmentError("control_response_invalid"); }
    chunks.push(value);
  }
  return Buffer.concat(chunks.map((chunk) => Buffer.from(chunk)), size).toString("utf8");
}
function delay(ms: number, signal: AbortSignal): Promise<void> { return new Promise((resolve, reject) => { if (signal.aborted) { reject(new EnrollmentError("enrollment_timeout")); return; } const onAbort = () => { clearTimeout(timer); reject(new EnrollmentError("enrollment_timeout")); }; const timer = setTimeout(() => { signal.removeEventListener("abort", onAbort); resolve(); }, ms); signal.addEventListener("abort", onAbort, { once: true }); }); }
function combineSignals(one: AbortSignal | undefined, two: AbortSignal): AbortSignal { if (one === undefined) return two; if (one.aborted || two.aborted) return AbortSignal.abort(); return AbortSignal.any([one, two]); }
