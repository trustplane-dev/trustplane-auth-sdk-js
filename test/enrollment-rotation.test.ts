import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { enrollmentKeyRotationTranscript, type EnrollmentKeyRotationChallenge } from "../src/index.js";

test("rotation transcript matches the frozen cross-client fixture", async () => {
  const f = JSON.parse(await readFile(new URL("../testdata/enrollment-key-rotation-v1.json", import.meta.url), "utf8")) as Record<string, string>;
  const value = (key: string): string => f[key]!;
  const challenge: EnrollmentKeyRotationChallenge = { challenge_id:value("challenge_id"), nonce:value("nonce"), enrollment_policy_ref:value("enrollment_policy_ref"), source_kind:"oidc_jwks", source_revision_id:value("source_revision_id"), required_proof_encoding:"jwt_compact", poll_capability:"capability", expires_at:value("expires_at"), old_key_id:value("old_key_id"), old_key_fingerprint_sha256:value("old_key_fingerprint_sha256"), target_distribution_target_id:value("target_distribution_target_id"), transcript_version:value("transcript_version"), issued_at:value("issued_at"), client_id:value("client_id"), auth_fleet_id:value("auth_fleet_id"), auth_site_id:value("auth_site_id") };
  assert.equal(enrollmentKeyRotationTranscript(challenge, value("new_public_key_b64url"), value("issued_at"), value("expires_at"), value("proof_digest_sha256"), value("proof_identity_sha256")).toString("utf8"), value("transcript_utf8"));
});
