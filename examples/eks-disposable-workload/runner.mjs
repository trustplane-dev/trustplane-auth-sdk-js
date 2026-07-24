import { readFile } from "node:fs/promises";
import {
  EnrollmentClient,
  ProtectedClient,
  WorkloadProfileClient,
  ed25519PrivateKeyFromBase64URL,
  generateLocalEd25519Key,
  jwtEnrollmentProof,
  workloadProfileSigningProfile,
} from "@trustplane/auth-sdk";

const required = [
  "TRUSTPLANE_CONTROL_URL",
  "TRUSTPLANE_ENROLLMENT_POLICY_REF",
  "TRUSTPLANE_TOKEN_FILE",
  "TRUSTPLANE_TOKEN_AUDIENCE",
  "TRUSTPLANE_IDENTITY_LABEL",
];
for (const name of required) {
  if ((process.env[name] ?? "").trim() === "") throw new Error(`missing_${name.toLowerCase()}`);
}

const controlURL = process.env.TRUSTPLANE_CONTROL_URL.trim();
const enrollmentPolicyRef = process.env.TRUSTPLANE_ENROLLMENT_POLICY_REF.trim();
const tokenFile = process.env.TRUSTPLANE_TOKEN_FILE.trim();
const tokenAudience = process.env.TRUSTPLANE_TOKEN_AUDIENCE.trim();
const identityLabel = process.env.TRUSTPLANE_IDENTITY_LABEL.trim();
const path = process.env.TRUSTPLANE_PATH?.trim() || "/api/customers";
const provider = process.env.TRUSTPLANE_PROVIDER?.trim() || "oidc_jwks";

function record(event, fields = {}) {
  console.log(JSON.stringify({ event, ...fields }));
}

function errorCode(error) {
  return typeof error?.code === "string" ? error.code : error instanceof Error ? error.message : "unknown_error";
}

function customerCount(text) {
  try {
    const decoded = JSON.parse(text);
    return Array.isArray(decoded?.customers) ? decoded.customers.length : null;
  } catch {
    return null;
  }
}

function denialReason(text, response) {
  try {
    const decoded = JSON.parse(text);
    if (typeof decoded?.reason === "string") return decoded.reason;
  } catch {
    // A non-JSON denial is still represented by its HTTP status.
  }
  return response.headers.get("x-trustplane-reason") ?? response.headers.get("www-authenticate") ?? "";
}

async function waitForProfile(resolver, input) {
  for (let attempt = 1; attempt <= 8; attempt++) {
    const resolved = await resolver.resolve(input);
    record("profile_resolution", {
      attempt,
      state: resolved.state,
      keyId: resolved.keyId,
      profileCount: resolved.profiles.length,
      retryAfterMs: resolved.retryAfterMs,
    });
    if (resolved.state === "active") return resolved;
    if (resolved.state !== "pending") throw Object.assign(new Error(`workload_profile_${resolved.state}`), { code: `workload_profile_${resolved.state}` });
    await new Promise((resolve) => setTimeout(resolve, Math.min(Math.max(resolved.retryAfterMs, 1_000), 15_000)));
  }
  throw Object.assign(new Error("workload_profile_pending_timeout"), { code: "workload_profile_pending_timeout" });
}

try {
  const token = (await readFile(tokenFile, "utf8")).trim();
  if (token.split(".").length !== 3) throw Object.assign(new Error("projected_oidc_token_invalid"), { code: "projected_oidc_token_invalid" });
  const claims = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString("utf8"));
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!audiences.includes(tokenAudience)) throw Object.assign(new Error("projected_oidc_token_audience_invalid"), { code: "projected_oidc_token_audience_invalid" });
  record("workload_identity_ready", { identity: identityLabel, provider });

  const localKey = generateLocalEd25519Key();
  const privateKey = ed25519PrivateKeyFromBase64URL(localKey.privateKeyB64URL);
  const enrollment = await new EnrollmentClient().enroll({
    controlURL,
    enrollmentPolicyRef,
    provider,
    privateKey,
    proofProvider: async (challenge) => {
      if (challenge.expected_audience !== tokenAudience) throw Object.assign(new Error("enrollment_challenge_audience_mismatch"), { code: "enrollment_challenge_audience_mismatch" });
      return jwtEnrollmentProof(token);
    },
    waitForActivation: true,
    timeoutMs: 120_000,
  });
  record("enrollment", {
    status: enrollment.status,
    decisionStatus: enrollment.decisionStatus,
    runtimeActivationStatus: enrollment.runtimeActivationStatus,
    keyId: enrollment.keyId,
    keyFingerprint: enrollment.keyFingerprint,
    expiresAt: enrollment.expiresAt,
    targetConfigurationVersion: enrollment.targetConfigurationVersion,
  });

  const resolver = new WorkloadProfileClient();
  const resolution = await waitForProfile(resolver, {
    controlURL,
    enrollmentPolicyRef,
    keyId: enrollment.keyId,
    privateKey,
  });
  const workloadProfile = resolver.selectProfile(resolution, "GET", path);
  record("profile_selected", {
    routeId: workloadProfile.canonicalRouteId,
    routePath: workloadProfile.routePath,
    acknowledgedTargetConfigurationVersion: workloadProfile.acknowledgedTargetConfigurationVersion,
  });

  const client = new ProtectedClient({ profile: workloadProfileSigningProfile(workloadProfile), privateKey });
  const prepared = client.prepare("GET", path, undefined, { "content-type": "application/json" });
  const first = await fetch(prepared.request.clone());
  const firstBody = await first.text();
  record("protected_request", {
    decision: first.ok ? "allow" : "deny",
    statusCode: first.status,
    customerCount: customerCount(firstBody),
    requestId: first.headers.get("x-trustplane-request-id") ?? "",
  });
  if (!first.ok) throw Object.assign(new Error(`protected_request_status_${first.status}`), { code: "protected_request_denied" });

  const replay = await fetch(prepared.request.clone());
  const replayBody = await replay.text();
  record("exact_replay", {
    decision: replay.ok ? "allow" : "deny",
    statusCode: replay.status,
    reason: denialReason(replayBody, replay),
  });
  if (replay.status !== 403) throw Object.assign(new Error(`replay_status_${replay.status}`), { code: "replay_not_denied" });
  record("pilot_complete", { result: "pass" });
} catch (error) {
  record("pilot_complete", { result: "fail", code: errorCode(error) });
  process.exitCode = 1;
}
