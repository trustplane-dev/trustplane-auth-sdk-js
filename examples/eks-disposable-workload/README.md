# Disposable EKS workload demo

This example demonstrates the caller-side TrustPlane flow from one Kubernetes
workload:

1. Read its short-lived projected OIDC token.
2. Generate an in-memory Ed25519 key and enroll it under a public enrollment
   policy.
3. Resolve that key's active signing profile without a Control Read Token or a
   preconfigured signing profile.
4. Send a signed request to the profile's protected route.
5. Replay the exact prepared request and require a `403` denial.

The private key never leaves the process and is discarded when the Job exits.
The runner logs only safe lifecycle, route, HTTP-status, and denial facts.

## Run

Install the example's pinned release and provide the public Control endpoint,
enrollment policy reference, identity label, and path to the workload's
projected token:

```sh
cd examples/eks-disposable-workload
npm install
TRUSTPLANE_CONTROL_URL=https://control.example \
TRUSTPLANE_ENROLLMENT_POLICY_REF=REPLACE_WITH_PUBLIC_ENROLLMENT_POLICY_REFERENCE \
TRUSTPLANE_TOKEN_FILE=/var/run/secrets/trustplane-oidc/token \
TRUSTPLANE_TOKEN_AUDIENCE=REPLACE_WITH_TRUST_ANCHOR_AUDIENCE \
TRUSTPLANE_IDENTITY_LABEL=system:serviceaccount:namespace:service-account \
node runner.mjs
```

The service account must be bound by the selected Trust Anchor source and the
projected token audience must match the enrollment challenge's expected
audience. The runner does not acquire or use a static bearer token, Control
Read Token, or manually configured signing profile.

An allowed first request followed by a denied `exact_replay` is the expected
result. The protected surface's audit trail is the system of record for the
authorization decision and replay reason.
