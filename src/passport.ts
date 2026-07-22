import {
  KeyObject,
  createPublicKey,
  randomBytes as cryptoRandomBytes,
  sign
} from "node:crypto";
import { SoftwareKeyBinding } from "./transcript.js";

export const DefaultPassportTTLSeconds = 600;

export interface PassportOptions {
  issuer: string;
  subject: string;
  audience: string;
  trustDomain: string;
  keyId: string;
  privateKey: KeyObject;
  ttlSeconds?: number;
  now?: Date;
  jti?: string;
  randomBytes?: (size: number) => Uint8Array;
}

export interface IssuedPassport {
  token: string;
  issuer: string;
  subject: string;
  audience: string;
  trustDomain: string;
  keyId: string;
  jti: string;
  issuedAt: Date;
  expiresAt: Date;
  publicKeyB64URL: string;
  keyBinding: string;
  passportShape: string;
}

const ed25519SpkiPrefix = Buffer.from("302a300506032b6570032100", "hex");

export function issuePassport(input: PassportOptions): IssuedPassport {
  const required: Record<string, string> = {
    issuer: input.issuer,
    subject: input.subject,
    audience: input.audience,
    trust_domain: input.trustDomain,
    kid: input.keyId
  };
  for (const [name, value] of Object.entries(required)) {
    if (value.trim() === "") throw new Error(`missing_${name}`);
    if (value !== value.trim()) throw new Error(`non_canonical_${name}`);
  }
  if (input.privateKey.type !== "private" || input.privateKey.asymmetricKeyType !== "ed25519") {
    throw new Error("invalid_private_key_type");
  }
  const ttlSeconds = input.ttlSeconds ?? DefaultPassportTTLSeconds;
  if (!Number.isInteger(ttlSeconds) || ttlSeconds <= 0) throw new Error("invalid_passport_ttl");
  const now = input.now ?? new Date();
  const issuedAt = Math.trunc(now.getTime() / 1000);
  if (!Number.isFinite(issuedAt) || issuedAt <= 0) throw new Error("invalid_passport_time");
  const random = input.randomBytes ?? cryptoRandomBytes;
  const jti = input.jti?.trim() || `jti-${Buffer.from(random(16)).toString("base64url")}`;
  const publicKeyB64URL = rawEd25519PublicKey(input.privateKey).toString("base64url");
  const header = { alg: "EdDSA", kid: input.keyId, typ: "JWT" };
  const claims = {
    iss: input.issuer,
    sub: input.subject,
    aud: input.audience,
    iat: issuedAt,
    exp: issuedAt + ttlSeconds,
    jti,
    trust_domain: input.trustDomain,
    cnf: { kid: publicKeyB64URL, public_key_b64url: publicKeyB64URL, key_binding: SoftwareKeyBinding }
  };
  const unsigned = `${Buffer.from(JSON.stringify(header)).toString("base64url")}.${Buffer.from(JSON.stringify(claims)).toString("base64url")}`;
  const signature = sign(null, Buffer.from(unsigned), input.privateKey).toString("base64url");
  return {
    token: `${unsigned}.${signature}`,
    issuer: input.issuer,
    subject: input.subject,
    audience: input.audience,
    trustDomain: input.trustDomain,
    keyId: input.keyId,
    jti,
    issuedAt: new Date(issuedAt * 1000),
    expiresAt: new Date((issuedAt + ttlSeconds) * 1000),
    publicKeyB64URL,
    keyBinding: SoftwareKeyBinding,
    passportShape: "passport-v0.1"
  };
}

export function rawEd25519PublicKey(privateKey: KeyObject): Buffer {
  const exported = Buffer.from(createPublicKey(privateKey).export({ format: "der", type: "spki" }));
  if (!exported.subarray(0, ed25519SpkiPrefix.byteLength).equals(ed25519SpkiPrefix) || exported.byteLength !== ed25519SpkiPrefix.byteLength + 32) {
    throw new Error("invalid_private_key_type");
  }
  return exported.subarray(ed25519SpkiPrefix.byteLength);
}
