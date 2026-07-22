import assert from "node:assert/strict";
import { verify } from "node:crypto";
import test from "node:test";
import {
  EnrollmentClient,
  ProtectedClient,
  brokerHeaders,
  buildBrokerRequest,
  ed25519PrivateKeyFromBase64URL,
  ed25519PrivateKeyFromSeed,
  enrollmentPoPTranscript,
  exportLocalEd25519Key,
  issuePassport,
  jwtEnrollmentProof,
  parseSigningProfile,
  rawEd25519PublicKey
} from "../src/index.js";

const privateKey = ed25519PrivateKeyFromSeed(Uint8Array.from({ length: 32 }, (_, index) => index));

test("issuePassport matches the current CLI passport shape", () => {
  const issued = issuePassport({
    issuer: "https://issuer.example", subject: "workload:orders", audience: "orders-api",
    trustDomain: "example", keyId: "kid-orders", privateKey,
    now: new Date(1_750_000_000_000), ttlSeconds: 600, jti: "jti-test"
  });
  const parts = issued.token.split(".");
  assert.equal(parts.length, 3);
  assert.ok(verify(null, Buffer.from(`${parts[0]}.${parts[1]}`), privateKey, Buffer.from(parts[2] ?? "", "base64url")));
  const claims = JSON.parse(Buffer.from(parts[1] ?? "", "base64url").toString("utf8")) as { trust_domain: string; cnf: { kid: string; key_binding: string } };
  assert.equal(claims.trust_domain, "example");
  assert.equal(claims.cnf.kid, issued.publicKeyB64URL);
  assert.equal(claims.cnf.key_binding, "software");
});

test("CLI base64url private keys round-trip", () => {
  const exported = exportLocalEd25519Key(privateKey);
  const parsed = ed25519PrivateKeyFromBase64URL(exported.privateKeyB64URL);
  assert.deepEqual(rawEd25519PublicKey(parsed), rawEd25519PublicKey(privateKey));
  assert.match(exported.fingerprintSHA256, /^sha256:[0-9a-f]{64}$/);
});

test("ProtectedClient signs all HTTP methods from an active key-grant profile", async () => {
  for (const method of ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]) {
    let captured: Request | undefined;
    const fetcher: typeof fetch = async (input) => {
      captured = input instanceof Request ? input : new Request(input);
      return new Response(null, { status: 204 });
    };
    const client = new ProtectedClient({
      profile: profile(method), privateKey, fetch: fetcher,
      now: () => new Date(1_750_000_000_000), randomBytes: (size) => new Uint8Array(size).fill(method.length)
    });
    const body = ["GET", "HEAD"].includes(method) ? undefined : "{\"ok\":true}";
    const response = await client.request(method, "/orders/123?b=2&a=1", body, { "Content-Type": "application/json" });
    assert.equal(response.status, 204);
    assert.equal(captured?.method, method);
    assert.equal(new URL(captured?.url ?? "").pathname, "/orders/123");
    for (const name of ["Authorization", "X-TrustPlane-Body-SHA256", "X-TrustPlane-Nonce", "X-TrustPlane-Proof", "X-TrustPlane-Transcript-SHA256"]) assert.ok(captured?.headers.get(name));
  }
  const client = new ProtectedClient({ profile: { ...profile("GET"), routeMatchType: "PathPrefix", routePath: "/api" }, privateKey });
  assert.throws(() => client.prepare("GET", "/apix"), /request_outside_signing_profile/);
  assert.throws(() => client.prepare("GET", "https://attacker.example/api"), /absolute_request_target_not_allowed/);
  for (const unsafe of ["api/1", "/api/..", "/api/%2Fadmin", "/api/{id}", "/api/"]) assert.throws(() => client.prepare("GET", unsafe), /unsafe_request_path/);
  const exact = new ProtectedClient({ profile: { ...profile("GET"), routePath: "/orders", routeMatchType: "Exact" }, privateKey });
  assert.equal(new URL(exact.prepare("GET", "?a=1").request.url).pathname, "/orders");
});

test("EnrollmentClient performs challenge, PoP, submission, and activation polling", async () => {
  let statusReads = 0;
  const publicKey = rawEd25519PublicKey(privateKey);
  const fetcher: typeof fetch = async (input, init) => {
    const request = input instanceof Request ? input : new Request(input, init);
    const path = new URL(request.url).pathname;
    if (path === "/v1/public/enrollment/challenges") {
      const body = await request.json() as { enrollment_policy_ref: string; public_key_b64url: string };
      assert.equal(body.enrollment_policy_ref, "enrpol_test");
      assert.equal(body.public_key_b64url, publicKey.toString("base64url"));
      return jsonResponse(201, { challenge_id: "challenge-1", nonce: "nonce-1", enrollment_policy_ref: "enrpol_test", source_kind: "kubernetes_service_account_oidc", source_revision_id: "revision-1", required_proof_encoding: "jwt_compact", expected_audience: "control-enroll", poll_capability: "poll-secret", expires_at: "2026-07-22T00:00:00Z" });
    }
    if (path === "/v1/public/enrollment/submissions") {
      const body = await request.json() as { proof: string; proof_encoding: string; pop_signature_b64url: string };
      assert.equal(body.proof, "provider.jwt.token");
      assert.equal(body.proof_encoding, "jwt_compact");
      assert.ok(verify(null, enrollmentPoPTranscript("challenge-1", "nonce-1", "enrpol_test", publicKey), privateKey, Buffer.from(body.pop_signature_b64url, "base64url")));
      return jsonResponse(202, { request_id: "request-1", status: "pending", decision_status: "approved", runtime_activation_status: "publishing" });
    }
    if (path === "/v1/public/enrollment/status/request-1") {
      statusReads++;
      assert.equal(request.headers.get("Authorization"), "Bearer poll-secret");
      return jsonResponse(200, { request_id: "request-1", status: "active", decision_status: "approved", runtime_activation_status: "active", created_key_id: "key-1", key_expires_at: "2026-08-22T00:00:00Z", target_configuration_version: 42 });
    }
    return jsonResponse(404, { code: "not_found" });
  };
  const result = await new EnrollmentClient({ fetch: fetcher }).enroll({
    controlURL: "https://control.example.test", enrollmentPolicyRef: "enrpol_test",
    provider: "kubernetes_service_account_oidc", privateKey,
    proofProvider: (challenge) => { assert.equal(challenge.expected_audience, "control-enroll"); return jwtEnrollmentProof("provider.jwt.token"); },
    pollIntervalMs: 1, timeoutMs: 1_000
  });
  assert.deepEqual({ status: result.status, decision: result.decisionStatus, activation: result.runtimeActivationStatus, keyId: result.keyId, version: result.targetConfigurationVersion, statusReads }, { status: "active", decision: "approved", activation: "active", keyId: "key-1", version: 42, statusReads: 1 });
  assert.doesNotMatch(JSON.stringify(result), /poll-secret|provider\.jwt\.token|nonce-1/);
});

test("broker IPC builder binds query, headers, body, context, and key intent", () => {
  const prepared = buildBrokerRequest({
    requestId: "broker-ipc-v1-success-001",
    request: {
      method: "POST", scheme: "https", authority: "orders.example", path: "/v1/orders",
      rawQuery: "currency=USD&expand=items", audience: "orders-api", routeId: "orders.create",
      contentEncoding: "identity", bodySHA256: "940a95d372e94ab3e795a0843fc195ad2dd9a161c6e227b0e18fd6d4a92ace93",
      nonce: "nonce-broker-ipc-v1-001", headers: [{ name: "content-type", value: "application/json" }],
      headerAllowList: ["content-type", "x-trustplane-nonce"]
    },
    context: { actor_type: "service", purpose: "create_order" },
    selectedContextFields: ["actor_type", "purpose"], requestedKeyBinding: "hardware_local",
    acceptableKeyBindings: ["hardware_local", "attested_workload"]
  });
  assert.equal(prepared.request.protocol, "local-json-ipc");
  assert.equal(prepared.request.http.query.sha256, "a897301294666a140e3d75a9495b1b312fd0802d5353e911b3edf15ffd081202");
  assert.equal(prepared.request.http.headers.selected.length, 2);
  const headers = brokerHeaders(prepared, {
    request_id: prepared.request.request_id, accepted: true, status: "allow",
    reason_code: "broker_passport_issued", issued_at: 1, expires_at: 2,
    artifacts: { passport: { format: "compact-jws", value: "passport", jti: "jti" }, stamp: { format: "ed25519-transcript-v1", value: "proof", transcript_sha256: "a".repeat(64) } }, error: null
  });
  assert.equal(headers.get("Authorization"), "Bearer passport");
  assert.equal(headers.get("X-TrustPlane-Proof"), "proof");
  assert.equal(headers.get("X-TrustPlane-Nonce"), "nonce-broker-ipc-v1-001");
});

function profile(method: string) {
  return parseSigningProfile({
    state: "active", reason: "active", key_origin: "trust_anchor_derived",
    request_base_url: "https://auth.example.test", environment_id: "env-1", client_id: "client-1",
    client_key_id: "key-1", kid: "kid-1", subject: "workload:1", trust_domain: "example",
    issuer: "https://issuer.example", route_grant_id: "grant-1", api_id: "api-1",
    authoring_route_id: "orders", canonical_route_id: "rt_0123456789abcdef0123456789abcdef",
    route_id: "rt_0123456789abcdef0123456789abcdef", route_match_type: "Exact",
    route_path: "/orders/{id}", method, audience: "orders-api"
  });
}

function jsonResponse(status: number, value: unknown): Response { return new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } }); }
