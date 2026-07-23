# TrustPlane Auth SDK for TypeScript

Node.js caller SDK for TrustPlane Auth.

The source API supports CLI-compatible Ed25519 keys and passports, `transcript-v1` signing, active Control key-grant profiles, arbitrary HTTP methods, TA-G1 public auto-enrollment, and broker IPC v1. Published packages can lag source changes; use a local checkout or packed tarball for unreleased APIs.

## Install

Install a verified release with an explicit package version:

```sh
npm install @trustplane/auth-sdk@0.2.2
```

## Signed request from a key grant

```ts
import {
  ProtectedClient,
  ed25519PrivateKeyFromBase64URL,
  parseSigningProfile
} from "@trustplane/auth-sdk";

const profile = parseSigningProfile(controlSigningProfileJSON);
const privateKey = ed25519PrivateKeyFromBase64URL(privateKeyFileContents.trim());
const client = new ProtectedClient({ profile, privateKey });

const response = await client.request(
  profile.method,
  "/orders/123?expand=items",
  undefined,
  { Accept: "application/json" }
);
```

Each request receives a fresh short-lived passport/JTI, nonce, canonical body/query/header digest, and proof. The client rejects a method or path outside the active profile, including sibling-prefix mistakes. Parameterized profiles require a concrete path (`/orders/123`, not `/orders/{id}`); encoded or ambiguous paths fail closed, query-only targets retain a literal profile path, and redirects are not followed with TrustPlane credentials.

## Auto-enrollment

```ts
import { EnrollmentClient, jwtEnrollmentProof } from "@trustplane/auth-sdk";

const result = await new EnrollmentClient().enroll({
  controlURL: "https://control.example",
  enrollmentPolicyRef: "enrpol_...",
  provider: "kubernetes_service_account_oidc",
  privateKey,
  proofProvider: async (challenge) =>
    jwtEnrollmentProof(await obtainAudienceBoundToken(challenge.expected_audience ?? ""))
});
```

The SDK validates Control's immutable source revision, Azure proof mode when applicable, and required encoding before invoking the proof callback. Helpers also build AWS IID and Azure IMDS attested-document proof values. The safe result never contains proof, key, nonce, signature, or poll capability material. Enrollment requires HTTPS.

Provider credential acquisition stays in the application callback so it can use the host's projected token, CI, SPIFFE, or cloud metadata client. The SDK owns the complete Control protocol. Once a submission is accepted, a polling deadline returns a safe `pending` result with the request ID instead of resubmitting the proof.

## Broker mode

`buildBrokerRequest`, `BrokerClient.issue`, and `brokerHeaders` provide the caller side of broker IPC v1 over a Unix socket. This package does not include the broker runtime.

## Runtime and scope

The package is Node-only because it uses `node:crypto` and Unix sockets. It does not embed a verifier, adapter, policy engine, SPIFFE issuer, deployment logic, Control administrative API, or CLI-only bundle/local-demo commands.

Raw local signing is software-only. Stronger signer classes must be fulfilled by an appropriate broker or signer; they are never simulated with an exportable key.
