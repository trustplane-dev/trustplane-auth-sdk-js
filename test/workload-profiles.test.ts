import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createPublicKey, verify } from "node:crypto";
import test from "node:test";
import {
  WorkloadProfileClient,
  WorkloadProfileError,
  ed25519PrivateKeyFromSeed,
  selectWorkloadProfile,
  workloadProfilePoPTranscript,
  workloadProfilePolicyFingerprint,
  workloadProfileSigningProfile
} from "../src/index.js";

const nowUnix = 1_760_000_000;
const clock = () => new Date(nowUnix * 1_000);
const privateKey = ed25519PrivateKeyFromSeed(Uint8Array.from({ length: 32 }, (_, index) => index));
const policyRef = "policy://tenant/workload";
const keyId = "ta-key-workload-001";

interface GoldenFixture {
  transcript_version: string;
  challenge_id: string;
  nonce: string;
  issued_at_unix: number;
  expires_at_unix: number;
  policy_ref: string;
  policy_fingerprint_sha256: string;
  key_id: string;
  public_key_b64url: string;
  transcript_b64url: string;
  signature_b64url: string;
}

test("workload-profile PoP transcript matches the shared golden fixture", async () => {
  const fixture = await fixtureJSON<GoldenFixture>();
  const transcript = workloadProfilePoPTranscript({
    transcript_version: "trustplane-workload-profile-resolution-pop-v1",
    challenge_id: fixture.challenge_id,
    nonce: fixture.nonce,
    issued_at_unix: fixture.issued_at_unix,
    expires_at_unix: fixture.expires_at_unix
  }, fixture.policy_ref, fixture.key_id);
  assert.equal(transcript.toString("base64url"), fixture.transcript_b64url);
  assert.equal(workloadProfilePolicyFingerprint(fixture.policy_ref), fixture.policy_fingerprint_sha256);
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(fixture.public_key_b64url, "base64url")]);
  assert.equal(verify(null, transcript, createPublicKey({ key: spki, format: "der", type: "spki" }), Buffer.from(fixture.signature_b64url, "base64url")), true);
});

test("WorkloadProfileClient creates a challenge, signs it, resolves profiles, and caches only to refresh", async () => {
  let challenges = 0;
  let resolves = 0;
  const fetcher: typeof fetch = async (input, init) => {
    const request = input instanceof Request ? input : new Request(input, init);
    const path = new URL(request.url).pathname;
    if (path === "/v1/public/workload-profiles/challenges") {
      challenges++;
      assert.deepEqual(await request.json(), { enrollment_policy_ref: policyRef, key_id: keyId });
      return jsonResponse(201, challenge());
    }
    if (path === "/v1/public/workload-profiles/resolve") {
      resolves++;
      const body = await request.json() as Record<string, unknown>;
      assert.deepEqual(Object.keys(body).sort(), ["challenge_id", "enrollment_policy_ref", "expires_at_unix", "issued_at_unix", "key_id", "nonce", "pop_signature_b64url"]);
      assert.equal(body.enrollment_policy_ref, policyRef);
      assert.equal(body.key_id, keyId);
      assert.equal(verify(null, workloadProfilePoPTranscript(challenge(), policyRef, keyId), createPublicKey(privateKey), Buffer.from(String(body.pop_signature_b64url), "base64url")), true);
      return jsonResponse(200, activeResolution());
    }
    return jsonResponse(404, { code: "not_found" });
  };
  const client = new WorkloadProfileClient({ fetch: fetcher, now: clock });
  const one = await client.resolve({ controlURL: "https://control.example.test", enrollmentPolicyRef: policyRef, keyId, privateKey });
  const two = await client.resolve({ controlURL: "https://control.example.test", enrollmentPolicyRef: policyRef, keyId, privateKey });
  assert.equal(challenges, 1);
  assert.equal(resolves, 1);
  assert.deepEqual(one, two);
  assert.equal(one.state, "active");
  assert.equal(one.profiles.length, 2);
  const selected = client.selectProfile(one, "GET", "/api/customers");
  assert.equal(selected.profileId, "wpr:customers:get");
  const legacy = workloadProfileSigningProfile(selected);
  assert.equal(legacy.requestBaseURL, "https://auth.example.test");
  assert.equal(legacy.keyId, `signing-${keyId}`);
  assert.equal(legacy.routeId, "customers.get");
});

test("WorkloadProfileClient preserves pending/inactive lifecycle states and validates pending retry", async () => {
  for (const state of ["pending", "inactive_key", "unavailable"] as const) {
    const client = new WorkloadProfileClient({
      now: clock,
      fetch: lifecycleFetcher(state)
    });
    const result = await client.resolve({ controlURL: "https://control.example.test", enrollmentPolicyRef: policyRef, keyId, privateKey });
    assert.equal(result.state, state);
    assert.deepEqual(result.profiles, []);
    assert.equal(result.retryAfterMs, state === "pending" ? 15_000 : 0);
  }
});

test("WorkloadProfileClient rejects pending responses with elapsed key or refresh boundaries", async () => {
  for (const field of ["key_expires_at_unix", "refresh_at_unix"] as const) {
    const client = new WorkloadProfileClient({
      now: clock,
      fetch: lifecycleFetcher("pending", (value) => { value[field] = nowUnix; })
    });
    await assert.rejects(client.resolve({ controlURL: "https://control.example.test", enrollmentPolicyRef: policyRef, keyId, privateKey }), /control_response_invalid/, field);
  }
});

test("WorkloadProfileClient re-resolves at the earliest Control refresh boundary", async () => {
  let currentUnix = nowUnix;
  let calls = 0;
  const client = new WorkloadProfileClient({
    now: () => new Date(currentUnix * 1_000),
    fetch: resolvingFetcher(() => {
      calls++;
      const profile = profileForTime("wpr:customers:get", "GET", currentUnix, 10);
      return {
        state: "active",
        policy_fingerprint_sha256: workloadProfilePolicyFingerprint(policyRef),
        key_id: keyId,
        signing_kid: `signing-${keyId}`,
        key_expires_at_unix: currentUnix + 100,
        refresh_at_unix: currentUnix + 10,
        profiles: [wireProfile(profile)]
      };
    }, () => challengeAt(currentUnix))
  });
  const options = { controlURL: "https://control.example.test", enrollmentPolicyRef: policyRef, keyId, privateKey };
  await client.resolve(options);
  await client.resolve(options);
  assert.equal(calls, 1);
  currentUnix += 10;
  await client.resolve(options);
  assert.equal(calls, 2);
});

test("WorkloadProfileClient requires a fresh resolution before selecting stale profiles", async () => {
  let currentUnix = nowUnix;
  const client = new WorkloadProfileClient({ now: () => new Date(currentUnix * 1_000), fetch: resolvingFetcher(activeResolution) });
  const result = await client.resolve({ controlURL: "https://control.example.test", enrollmentPolicyRef: policyRef, keyId, privateKey });
  currentUnix += 301;
  assert.throws(() => client.selectProfile(result, "GET", "/api/customers"), /workload_profile_refresh_required/);
});

test("WorkloadProfileClient rejects different-key, policy, expiry, and private-field response drift", async () => {
  const mutations: Array<[string, (value: Record<string, unknown>) => void]> = [
    ["other policy", (value) => { value.policy_fingerprint_sha256 = "sha256:" + "a".repeat(64); }],
    ["other key", (value) => { value.key_id = "other-key"; }],
    ["expired key", (value) => { value.key_expires_at_unix = nowUnix; }],
    ["unsupported route match type", (value) => { (value.profiles as Array<Record<string, unknown>>)[0]!.route_match_type = "Template"; }],
    ["over-bound profile set", (value) => { value.profiles = Array.from({ length: 129 }, () => wireProfile(profile("wpr:customers:get", "GET"))); }],
    ["non-deterministic profile order", (value) => { (value.profiles as Array<Record<string, unknown>>).reverse(); }],
    ["private coordinate", (value) => { (value.profiles as Array<Record<string, unknown>>)[0]!.private_upstream_url = "https://private.example.test"; }]
  ];
  for (const [name, mutate] of mutations) {
    const client = new WorkloadProfileClient({ now: clock, fetch: resolvingFetcher(() => { const value = activeResolution(); mutate(value); return value; }) });
    await assert.rejects(client.resolve({ controlURL: "https://control.example.test", enrollmentPolicyRef: policyRef, keyId, privateKey }), new RegExp("control_response_invalid"), name);
  }
});

test("local workload profile selection rejects zero and ambiguous concrete-path matches", () => {
  const profiles = profilesForResolution();
  assert.equal(selectWorkloadProfile(profiles, "POST", "/api/customers").profileId, "wpr:customers:post");
  assert.throws(() => selectWorkloadProfile(profiles, "GET", "/api/not-customers"), WorkloadProfileError);
  assert.throws(() => selectWorkloadProfile([...profiles, { ...profiles[0]!, profileId: "wpr:customers:get:duplicate" }], "GET", "/api/customers"), /workload_profile_ambiguous/);
  assert.throws(() => selectWorkloadProfile(profiles, "GET", "/api/customers%2Fadmin"), /unsafe_request_path/);
});

function challenge() {
  return {
    transcript_version: "trustplane-workload-profile-resolution-pop-v1",
    challenge_id: "wpr-challenge-001",
    nonce: "nonce-001",
    issued_at_unix: nowUnix,
    expires_at_unix: nowUnix + 120
  } as const;
}

function activeResolution(): Record<string, unknown> {
  return {
    state: "active",
    policy_fingerprint_sha256: workloadProfilePolicyFingerprint(policyRef),
    key_id: keyId,
    signing_kid: `signing-${keyId}`,
    key_expires_at_unix: nowUnix + 3_600,
    refresh_at_unix: nowUnix + 300,
    profiles: profilesForResolution().map(wireProfile)
  };
}

function profilesForResolution() {
  return [
    profile("wpr:customers:get", "GET"),
    profile("wpr:customers:post", "POST")
  ];
}

function profile(profileId: string, method: string) {
  return profileForTime(profileId, method, nowUnix, 300);
}

function profileForTime(profileId: string, method: string, issuedAtUnix: number, refreshSeconds: number) {
  return {
    profileId,
    profileVersion: "workload-signing-profile-v1" as const,
    authBaseURL: "https://auth.example.test",
    keyId,
    kid: `signing-${keyId}`,
    subject: "workload:customers",
    issuer: "https://issuer.example.test",
    trustDomain: "example.test",
    audience: "customers-api",
    canonicalRouteId: `customers.${method.toLowerCase()}`,
    method,
    routeMatchType: "Exact" as const,
    routePath: "/api/customers",
    acknowledgedTargetConfigurationVersion: 7,
    expiresAtUnix: issuedAtUnix + Math.max(refreshSeconds, 1) * 2,
    refreshAtUnix: issuedAtUnix + refreshSeconds
  };
}

function wireProfile(value: ReturnType<typeof profile>) {
  return {
    profile_id: value.profileId,
    profile_version: value.profileVersion,
    auth_base_url: value.authBaseURL,
    key_id: value.keyId,
    kid: value.kid,
    subject: value.subject,
    issuer: value.issuer,
    trust_domain: value.trustDomain,
    audience: value.audience,
    canonical_route_id: value.canonicalRouteId,
    method: value.method,
    route_match_type: value.routeMatchType,
    route_path: value.routePath,
    acknowledged_target_configuration_version: value.acknowledgedTargetConfigurationVersion,
    expires_at_unix: value.expiresAtUnix,
    refresh_at_unix: value.refreshAtUnix
  };
}

function lifecycleFetcher(state: "pending" | "inactive_key" | "unavailable", mutate?: (value: Record<string, unknown>) => void): typeof fetch {
  return resolvingFetcher(() => {
    const value: Record<string, unknown> = {
    state,
    policy_fingerprint_sha256: workloadProfilePolicyFingerprint(policyRef),
    key_id: keyId,
    signing_kid: `signing-${keyId}`,
    key_expires_at_unix: state === "inactive_key" ? nowUnix - 1 : nowUnix + 3_600,
    refresh_at_unix: nowUnix + 300,
    profiles: [],
    ...(state === "pending" ? { retry_after_seconds: 15 } : {})
    };
    mutate?.(value);
    return value;
  });
}

function resolvingFetcher(result: () => Record<string, unknown>, challengeResult: () => Record<string, unknown> = challenge): typeof fetch {
  return async (input, init) => {
    const request = input instanceof Request ? input : new Request(input, init);
    if (new URL(request.url).pathname === "/v1/public/workload-profiles/challenges") return jsonResponse(201, challengeResult());
    return jsonResponse(200, result());
  };
}

function challengeAt(issuedAtUnix: number): Record<string, unknown> {
  return { ...challenge(), issued_at_unix: issuedAtUnix, expires_at_unix: issuedAtUnix + 120 };
}

function jsonResponse(status: number, value: unknown): Response {
  const headers: Record<string, string> = { "Content-Type": "application/json", "Cache-Control": "no-store" };
  if ((value as { state?: unknown }).state === "pending") headers["Retry-After"] = "15";
  return new Response(JSON.stringify(value), { status, headers });
}

async function fixtureJSON<T>(): Promise<T> {
  return JSON.parse(await readFile(new URL("../testdata/workload-profile-resolution-v1/golden-transcript.json", import.meta.url), "utf8")) as T;
}
