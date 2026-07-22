# Current caller parity

| Capability | SDK API |
| --- | --- |
| Generate/import/export local software key | `generateLocalEd25519Key`, `ed25519PrivateKeyFromBase64URL`, `exportLocalEd25519Key` |
| Issue short-lived local passport | `issuePassport` |
| Canonical body/query/header transcript | `buildRequest` |
| Raw passport-bound proof | `signRequest` |
| Active key-grant profile validation | `parseSigningProfile` |
| Route-safe signed HTTP request | `ProtectedClient.prepare`, `ProtectedClient.request` |
| Public TA-G1 auto-enrollment protocol | `EnrollmentClient.enroll` plus an application proof callback |
| JWT, AWS IID, Azure IMDS proof values | enrollment proof helpers |
| Broker IPC v1 caller | `buildBrokerRequest`, `BrokerClient.issue`, `brokerHeaders` |

Operator-only verification, bundle authoring/signing, runtime startup, and deployment commands are deliberately excluded because they are not caller SDK operations.

Provider credential acquisition is injected because Kubernetes, CI, SPIFFE, and cloud identity libraries differ by host environment. The SDK validates the server-bound requirement and owns challenge, PoP, submission, retry, bounded response handling, capability polling, and activation status normalization.
