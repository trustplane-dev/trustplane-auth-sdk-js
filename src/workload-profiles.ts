import { KeyObject, createHash, sign } from "node:crypto";
import { profileMatches, validateConcreteRequestPath, type ControlSigningProfile, type SigningProfile } from "./profile.js";

/** Versioned proof domain for public workload-profile resolution. */
export const WorkloadProfilePoPDomain = "trustplane-workload-profile-resolution-pop-v1";
export const WorkloadProfileTranscriptVersion = "trustplane-workload-profile-resolution-pop-v1";
export const WorkloadProfileChallengePath = "/v1/public/workload-profiles/challenges";
export const WorkloadProfileResolvePath = "/v1/public/workload-profiles/resolve";

const maxResponseBytes = 1_048_576;
const maxChallengeLifetimeSeconds = 300;
const maxProfiles = 128;
const pendingRetryAfterSeconds = 15;
const states = new Set(["active", "pending", "inactive_key", "unavailable"]);
const methods = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);

export interface WorkloadProfileChallenge {
  transcript_version: typeof WorkloadProfileTranscriptVersion;
  challenge_id: string;
  nonce: string;
  issued_at_unix: number;
  expires_at_unix: number;
}

/** Public, key-bound signing material returned by Control. */
export interface WorkloadSigningProfile {
  profileId: string;
  profileVersion: "workload-signing-profile-v1";
  authBaseURL: string;
  /** Enrolled client-key record ID; use only for lifecycle binding. */
  keyId: string;
  /** Exact Control-issued JWT signing KID. */
  kid: string;
  subject: string;
  issuer: string;
  trustDomain: string;
  audience: string;
  canonicalRouteId: string;
  method: string;
  routeMatchType: "Exact" | "PathPrefix";
  routePath: string;
  acknowledgedTargetConfigurationVersion: number;
  expiresAtUnix: number;
  refreshAtUnix: number;
}

export interface WorkloadProfileResolution {
  state: "active" | "pending" | "inactive_key" | "unavailable";
  policyFingerprintSHA256: string;
  keyId: string;
  signingKid: string;
  keyExpiresAtUnix: number;
  refreshAtUnix: number;
  profiles: WorkloadSigningProfile[];
  /** Set only for Control's stable pending lifecycle response. */
  retryAfterMs: number;
}

export interface WorkloadProfileResolveOptions {
  controlURL: string;
  enrollmentPolicyRef: string;
  keyId: string;
  privateKey: KeyObject;
  signal?: AbortSignal;
}

export interface WorkloadProfileClientOptions {
  fetch?: typeof globalThis.fetch;
  now?: () => Date;
}

export class WorkloadProfileError extends Error {
  readonly code: string;
  readonly statusCode: number;
  readonly retryAfterMs: number;

  constructor(code: string, statusCode = 0, retryAfterMs = 0) {
    super(code);
    this.name = "WorkloadProfileError";
    this.code = code;
    this.statusCode = statusCode;
    this.retryAfterMs = retryAfterMs;
  }
}

interface CachedResolution {
  expiresAtMs: number;
  resolution: WorkloadProfileResolution;
}

interface RawResolution {
  state: unknown;
  policy_fingerprint_sha256: unknown;
  key_id: unknown;
  key_expires_at_unix: unknown;
  refresh_at_unix: unknown;
  profiles: unknown;
  retry_after_seconds?: unknown;
}

/**
 * Resolves the caller's own active profiles with an Ed25519 proof. It sends no
 * Control/operator credential and never exposes the local private key.
 */
export class WorkloadProfileClient {
  private readonly fetcher: typeof globalThis.fetch;
  private readonly clock: () => Date;
  private readonly cache = new Map<string, CachedResolution>();

  constructor(options: WorkloadProfileClientOptions = {}) {
    this.fetcher = options.fetch ?? globalThis.fetch;
    this.clock = options.now ?? (() => new Date());
  }

  async resolve(input: WorkloadProfileResolveOptions): Promise<WorkloadProfileResolution> {
    const base = controlBaseURL(input.controlURL);
    validateResolveInput(input);
    const cacheKey = `${base.href}\u0000${input.enrollmentPolicyRef}\u0000${input.keyId}`;
    const cached = this.cache.get(cacheKey);
    if (cached !== undefined) {
      if (cached.expiresAtMs > this.clock().getTime()) return cloneResolution(cached.resolution);
      this.cache.delete(cacheKey);
    }

    const challenge = await this.createChallenge(base, input);
    const signature = sign(null, workloadProfilePoPTranscript(challenge, input.enrollmentPolicyRef, input.keyId), input.privateKey).toString("base64url");
    const response = await this.json<RawResolution>(base, WorkloadProfileResolvePath, {
      method: "POST",
      body: JSON.stringify({
        enrollment_policy_ref: input.enrollmentPolicyRef,
        key_id: input.keyId,
        challenge_id: challenge.challenge_id,
        nonce: challenge.nonce,
        issued_at_unix: challenge.issued_at_unix,
        expires_at_unix: challenge.expires_at_unix,
        pop_signature_b64url: signature
      }),
      ...(input.signal === undefined ? {} : { signal: input.signal })
    });
    const resolution = validateResolution(response.value, input.enrollmentPolicyRef, input.keyId, this.nowUnix(), response.retryAfterMs);
    if (resolution.state === "active") {
      const expiresAtMs = cacheExpiry(resolution) * 1_000;
      if (expiresAtMs > this.clock().getTime()) this.cache.set(cacheKey, { expiresAtMs, resolution: cloneResolution(resolution) });
    }
    return resolution;
  }

  /** Discards a single cached active result, or all cached results. */
  clearCache(input?: Pick<WorkloadProfileResolveOptions, "controlURL" | "enrollmentPolicyRef" | "keyId">): void {
    if (input === undefined) {
      this.cache.clear();
      return;
    }
    const base = controlBaseURL(input.controlURL);
    this.cache.delete(`${base.href}\u0000${input.enrollmentPolicyRef}\u0000${input.keyId}`);
  }

  /** Selects exactly one locally held profile for a concrete HTTP request. */
  selectProfile(resolution: WorkloadProfileResolution, method: string, path: string): WorkloadSigningProfile {
    if (resolution.state !== "active") throw new WorkloadProfileError("workload_profile_not_active");
    const nowUnix = this.nowUnix();
    if (resolution.keyExpiresAtUnix <= nowUnix || resolution.refreshAtUnix <= nowUnix) throw new WorkloadProfileError("workload_profile_refresh_required");
    if (resolution.profiles.some((profile) => profile.expiresAtUnix <= nowUnix || profile.refreshAtUnix <= nowUnix)) throw new WorkloadProfileError("workload_profile_refresh_required");
    return selectWorkloadProfile(resolution.profiles, method, path);
  }

  private async createChallenge(base: URL, input: WorkloadProfileResolveOptions): Promise<WorkloadProfileChallenge> {
    const response = await this.json<unknown>(base, WorkloadProfileChallengePath, {
      method: "POST",
      body: JSON.stringify({ enrollment_policy_ref: input.enrollmentPolicyRef, key_id: input.keyId }),
      ...(input.signal === undefined ? {} : { signal: input.signal })
    });
    return validateChallenge(response.value, this.nowUnix());
  }

  private async json<T>(base: URL, path: string, init: RequestInit): Promise<{ value: T; retryAfterMs: number }> {
    const target = new URL(base);
    target.pathname = `${target.pathname.replace(/\/$/, "")}${path}`;
    const headers = new Headers(init.headers);
    headers.set("Accept", "application/json");
    if (init.body !== undefined) headers.set("Content-Type", "application/json");
    let response: Response;
    try {
      response = await this.fetcher(target, { ...init, headers, redirect: "manual" });
    } catch {
      if (init.signal?.aborted) throw new WorkloadProfileError("workload_profile_resolution_aborted");
      throw new WorkloadProfileError("control_unavailable");
    }
    const raw = await readLimitedResponse(response);
    const retryAfterMs = retryAfterMilliseconds(response.headers.get("Retry-After"));
    if (!response.ok) {
      if (response.status === 429) throw new WorkloadProfileError("control_throttled", 429, retryAfterMs);
      if (response.status >= 500) throw new WorkloadProfileError("control_transient_failure", response.status, retryAfterMs);
      // Public resolver failures deliberately do not distinguish policy/key,
      // challenge, signature, expiry, or replay failures.
      throw new WorkloadProfileError("workload_profile_resolution_failed", response.status, retryAfterMs);
    }
    if (!cacheControlNoStore(response.headers.get("Cache-Control"))) throw new WorkloadProfileError("control_response_invalid");
    try {
      return { value: JSON.parse(raw) as T, retryAfterMs };
    } catch {
      throw new WorkloadProfileError("control_response_invalid");
    }
  }

  private nowUnix(): number { return Math.floor(this.clock().getTime() / 1_000); }
}

/** Exact UTF-8 v1 proof transcript, including its terminal newline. */
export function workloadProfilePoPTranscript(challenge: WorkloadProfileChallenge, enrollmentPolicyRef: string, keyId: string): Buffer {
  if (!isExactText(enrollmentPolicyRef) || !isExactText(keyId)) throw new WorkloadProfileError("invalid_workload_profile_input");
  if (challenge.transcript_version !== WorkloadProfileTranscriptVersion || !isExactText(challenge.challenge_id) || !isExactText(challenge.nonce) || !Number.isSafeInteger(challenge.issued_at_unix) || !Number.isSafeInteger(challenge.expires_at_unix) || challenge.issued_at_unix <= 0 || challenge.expires_at_unix <= challenge.issued_at_unix) throw new WorkloadProfileError("invalid_workload_profile_challenge");
  return Buffer.from([
    WorkloadProfilePoPDomain,
    "POST",
    WorkloadProfileResolvePath,
    challenge.challenge_id,
    challenge.nonce,
    String(challenge.issued_at_unix),
    String(challenge.expires_at_unix),
    policyFingerprint(enrollmentPolicyRef),
    keyId,
    ""
  ].join("\n"), "utf8");
}

/** SHA-256 policy-reference binding used in the public resolver response. */
export function workloadProfilePolicyFingerprint(enrollmentPolicyRef: string): string {
  if (!isExactText(enrollmentPolicyRef)) throw new WorkloadProfileError("invalid_workload_profile_input");
  return policyFingerprint(enrollmentPolicyRef);
}

/**
 * Locally selects a single active profile. A request never causes a grant or
 * route lookup at Control; zero or ambiguous matches fail closed.
 */
export function selectWorkloadProfile(profiles: readonly WorkloadSigningProfile[], method: string, concretePath: string): WorkloadSigningProfile {
  const normalizedMethod = method.trim().toUpperCase();
  if (!methods.has(normalizedMethod)) throw new WorkloadProfileError("invalid_request_method");
  const path = concreteRequestPath(concretePath);
  const matches = profiles.filter((profile) => profileMatches(asSigningProfile(profile), normalizedMethod, path));
  if (matches.length === 0) throw new WorkloadProfileError("workload_profile_not_found");
  if (matches.length !== 1) throw new WorkloadProfileError("workload_profile_ambiguous");
  return { ...matches[0]! };
}

/** Adapts a bounded workload profile for the existing backward-compatible ProtectedClient. */
export function workloadProfileSigningProfile(profile: WorkloadSigningProfile): SigningProfile {
  return asSigningProfile(profile);
}

function validateResolveInput(input: WorkloadProfileResolveOptions): void {
  if (!isExactText(input.enrollmentPolicyRef) || !isExactText(input.keyId)) throw new WorkloadProfileError("invalid_workload_profile_input");
  if (input.privateKey.type !== "private" || input.privateKey.asymmetricKeyType !== "ed25519") throw new WorkloadProfileError("invalid_private_key_type");
}

function validateChallenge(value: unknown, nowUnix: number): WorkloadProfileChallenge {
  if (!isObject(value) || !hasOnly(value, ["transcript_version", "challenge_id", "nonce", "issued_at_unix", "expires_at_unix"])) throw new WorkloadProfileError("control_response_invalid");
  const challenge: WorkloadProfileChallenge = {
    transcript_version: value.transcript_version as typeof WorkloadProfileTranscriptVersion,
    challenge_id: stringField(value, "challenge_id"),
    nonce: stringField(value, "nonce"),
    issued_at_unix: unixField(value, "issued_at_unix"),
    expires_at_unix: unixField(value, "expires_at_unix")
  };
  if (challenge.transcript_version !== WorkloadProfileTranscriptVersion || !isExactText(challenge.challenge_id) || !isExactText(challenge.nonce)) throw new WorkloadProfileError("control_response_invalid");
  if (challenge.expires_at_unix <= challenge.issued_at_unix || challenge.expires_at_unix - challenge.issued_at_unix > maxChallengeLifetimeSeconds || challenge.issued_at_unix > nowUnix + 30 || challenge.expires_at_unix <= nowUnix) throw new WorkloadProfileError("control_response_invalid");
  return challenge;
}

function validateResolution(value: unknown, policyRef: string, keyId: string, nowUnix: number, retryAfterHeaderMs: number): WorkloadProfileResolution {
  if (!isObject(value)) throw new WorkloadProfileError("control_response_invalid");
  const state = stringField(value, "state") as WorkloadProfileResolution["state"];
  const allowed = state === "pending"
    ? ["state", "policy_fingerprint_sha256", "key_id", "signing_kid", "key_expires_at_unix", "refresh_at_unix", "profiles", "retry_after_seconds"]
    : ["state", "policy_fingerprint_sha256", "key_id", "signing_kid", "key_expires_at_unix", "refresh_at_unix", "profiles"];
  if (!states.has(state) || !hasOnly(value, allowed)) throw new WorkloadProfileError("control_response_invalid");
  const policyFingerprintSHA256 = stringField(value, "policy_fingerprint_sha256");
  const responseKeyID = stringField(value, "key_id");
  const signingKid = stringField(value, "signing_kid");
  const keyExpiresAtUnix = unixField(value, "key_expires_at_unix");
  const refreshAtUnix = unixField(value, "refresh_at_unix");
  if (policyFingerprintSHA256 !== policyFingerprint(policyRef) || responseKeyID !== keyId || !isSHA256Fingerprint(policyFingerprintSHA256)) throw new WorkloadProfileError("control_response_invalid");
  if (!Array.isArray(value.profiles) || value.profiles.length > maxProfiles) throw new WorkloadProfileError("control_response_invalid");
  if (state !== "active" && value.profiles.length !== 0) throw new WorkloadProfileError("control_response_invalid");
  const profiles = value.profiles.map((profile) => validateProfile(profile, responseKeyID, signingKid, nowUnix, refreshAtUnix));
  if (!deterministicallyOrdered(profiles)) throw new WorkloadProfileError("control_response_invalid");
  let retryAfterMs = 0;
  if (state === "pending") {
    const seconds = positiveInteger(value.retry_after_seconds);
    if (seconds !== pendingRetryAfterSeconds || retryAfterHeaderMs !== seconds * 1_000) throw new WorkloadProfileError("control_response_invalid");
    retryAfterMs = seconds * 1_000;
  }
  if (state === "active" || state === "pending") {
    if (keyExpiresAtUnix <= nowUnix || refreshAtUnix <= nowUnix || refreshAtUnix > keyExpiresAtUnix) throw new WorkloadProfileError("control_response_invalid");
  }
  if (state === "active") {
    if (profiles.length === 0) throw new WorkloadProfileError("control_response_invalid");
  }
  return { state, policyFingerprintSHA256, keyId: responseKeyID, signingKid, keyExpiresAtUnix, refreshAtUnix, profiles, retryAfterMs };
}

function validateProfile(value: unknown, keyID: string, signingKid: string, nowUnix: number, resolutionRefreshAtUnix: number): WorkloadSigningProfile {
  const fields = ["profile_id", "profile_version", "auth_base_url", "key_id", "kid", "subject", "issuer", "trust_domain", "audience", "canonical_route_id", "method", "route_match_type", "route_path", "acknowledged_target_configuration_version", "expires_at_unix", "refresh_at_unix"];
  if (!isObject(value) || !hasOnly(value, fields)) throw new WorkloadProfileError("control_response_invalid");
  const profile: WorkloadSigningProfile = {
    profileId: stringField(value, "profile_id"),
    profileVersion: stringField(value, "profile_version") as WorkloadSigningProfile["profileVersion"],
    authBaseURL: stringField(value, "auth_base_url"),
    keyId: stringField(value, "key_id"),
    kid: stringField(value, "kid"),
    subject: stringField(value, "subject"),
    issuer: stringField(value, "issuer"),
    trustDomain: stringField(value, "trust_domain"),
    audience: stringField(value, "audience"),
    canonicalRouteId: stringField(value, "canonical_route_id"),
    method: stringField(value, "method"),
    routeMatchType: stringField(value, "route_match_type") as WorkloadSigningProfile["routeMatchType"],
    routePath: stringField(value, "route_path"),
    acknowledgedTargetConfigurationVersion: positiveInteger(value.acknowledged_target_configuration_version),
    expiresAtUnix: unixField(value, "expires_at_unix"),
    refreshAtUnix: unixField(value, "refresh_at_unix")
  };
  if (![profile.profileId, profile.authBaseURL, profile.keyId, profile.kid, profile.subject, profile.issuer, profile.trustDomain, profile.audience, profile.canonicalRouteId, profile.method, profile.routePath].every(isExactText) || profile.profileVersion !== "workload-signing-profile-v1" || profile.keyId !== keyID || profile.kid !== signingKid || !methods.has(profile.method) || !["Exact", "PathPrefix"].includes(profile.routeMatchType) || profile.acknowledgedTargetConfigurationVersion === 0 || profile.expiresAtUnix <= nowUnix || profile.refreshAtUnix <= nowUnix || profile.refreshAtUnix > profile.expiresAtUnix || profile.refreshAtUnix > resolutionRefreshAtUnix) throw new WorkloadProfileError("control_response_invalid");
  validatePublicAuthBaseURL(profile.authBaseURL);
  validateProfileRoute(profile.routePath, profile.routeMatchType);
  return profile;
}

function asSigningProfile(profile: WorkloadSigningProfile): SigningProfile {
  const control: ControlSigningProfile = {
    state: "active", reason: "active", key_origin: "trust_anchor_derived",
    request_base_url: profile.authBaseURL, environment_id: "", client_id: "", client_key_id: profile.keyId,
    kid: profile.kid, subject: profile.subject, trust_domain: profile.trustDomain, issuer: profile.issuer,
    route_grant_id: profile.profileId, canonical_route_id: profile.canonicalRouteId, route_id: profile.canonicalRouteId,
    route_match_type: profile.routeMatchType, route_path: profile.routePath, method: profile.method,
    audience: profile.audience, target_configuration_version: profile.acknowledgedTargetConfigurationVersion
  };
  return {
    state: "active", reason: "active", keyOrigin: "trust_anchor_derived", requestBaseURL: profile.authBaseURL,
    keyId: profile.kid, subject: profile.subject, trustDomain: profile.trustDomain, issuer: profile.issuer,
    routeId: profile.canonicalRouteId, canonicalRouteId: profile.canonicalRouteId,
    routeMatchType: profile.routeMatchType, routePath: profile.routePath, method: profile.method,
    audience: profile.audience, control
  };
}

function concreteRequestPath(value: string): string {
  let reference: URL;
  try { reference = new URL(value, "https://relative.invalid"); } catch { throw new WorkloadProfileError("unsafe_request_path"); }
  if (reference.origin !== "https://relative.invalid" || reference.hash !== "") throw new WorkloadProfileError("unsafe_request_path");
  const rawPath = value.split(/[?#]/, 1)[0] ?? "";
  try { validateConcreteRequestPath(reference.pathname, rawPath); } catch { throw new WorkloadProfileError("unsafe_request_path"); }
  return reference.pathname;
}

function validatePublicAuthBaseURL(value: string): void {
  let url: URL;
  try { url = new URL(value); } catch { throw new WorkloadProfileError("control_response_invalid"); }
  if (url.protocol !== "https:" || url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") throw new WorkloadProfileError("control_response_invalid");
}

function validateProfileRoute(path: string, matchType: WorkloadSigningProfile["routeMatchType"]): void {
  if (!path.startsWith("/") || path.includes("//") || path.includes("\\") || path.includes("%") || path.includes("?") || path.includes("#") || (path !== "/" && path.endsWith("/"))) throw new WorkloadProfileError("control_response_invalid");
  for (const part of path.slice(1).split("/")) {
    if (part === "." || part === "..") throw new WorkloadProfileError("control_response_invalid");
    if (part.includes("{") || part.includes("}")) {
      if (matchType !== "Exact" || !/^\{[^{}\/]+\}$/.test(part)) throw new WorkloadProfileError("control_response_invalid");
    }
  }
}

function controlBaseURL(raw: string): URL {
  let parsed: URL;
  try { parsed = new URL(raw); } catch { throw new WorkloadProfileError("invalid_control_url"); }
  if (raw.trim() !== raw || parsed.protocol !== "https:" || parsed.username !== "" || parsed.password !== "" || parsed.search !== "" || parsed.hash !== "") throw new WorkloadProfileError("invalid_control_url");
  return parsed;
}

function cacheExpiry(resolution: WorkloadProfileResolution): number {
  return Math.min(resolution.keyExpiresAtUnix, resolution.refreshAtUnix, ...resolution.profiles.flatMap((profile) => [profile.expiresAtUnix, profile.refreshAtUnix]));
}

function cloneResolution(resolution: WorkloadProfileResolution): WorkloadProfileResolution {
  return { ...resolution, profiles: resolution.profiles.map((profile) => ({ ...profile })) };
}

function deterministicallyOrdered(profiles: readonly WorkloadSigningProfile[]): boolean {
  for (let index = 1; index < profiles.length; index++) {
    const previous = profiles[index - 1]!;
    const current = profiles[index]!;
    const comparison = previous.canonicalRouteId.localeCompare(current.canonicalRouteId) || previous.profileId.localeCompare(current.profileId);
    if (comparison >= 0) return false;
  }
  return true;
}

function policyFingerprint(value: string): string { return `sha256:${createHash("sha256").update(value, "utf8").digest("hex")}`; }
function isSHA256Fingerprint(value: string): boolean { return /^sha256:[0-9a-f]{64}$/.test(value); }
function isExactText(value: string): boolean { return value !== "" && value.trim() === value && !value.includes("\n") && !value.includes("\r"); }
function isObject(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === "object" && !Array.isArray(value); }
function hasOnly(value: Record<string, unknown>, fields: readonly string[]): boolean { const keys = Object.keys(value); return keys.length === fields.length && keys.every((key) => fields.includes(key)); }
function stringField(value: Record<string, unknown>, field: string): string { const candidate = value[field]; if (typeof candidate !== "string") throw new WorkloadProfileError("control_response_invalid"); return candidate; }
function unixField(value: Record<string, unknown>, field: string): number {
  const candidate = value[field];
  if (typeof candidate !== "number" || !Number.isSafeInteger(candidate) || candidate <= 0) throw new WorkloadProfileError("control_response_invalid");
  return candidate;
}
function positiveInteger(value: unknown): number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? value : 0;
}
function cacheControlNoStore(value: string | null): boolean { return value?.split(",").some((directive) => directive.trim().toLowerCase() === "no-store") ?? false; }
function retryAfterMilliseconds(value: string | null): number {
  if (value === null) return 0;
  const seconds = Number(value);
  return Number.isInteger(seconds) && seconds > 0 && seconds <= 300 ? seconds * 1_000 : 0;
}
async function readLimitedResponse(response: Response): Promise<string> {
  if (response.body === null) return "";
  const reader = response.body.getReader(); const chunks: Uint8Array[] = []; let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxResponseBytes) { await reader.cancel(); throw new WorkloadProfileError("control_response_invalid"); }
    chunks.push(value);
  }
  return Buffer.concat(chunks.map((chunk) => Buffer.from(chunk)), size).toString("utf8");
}
