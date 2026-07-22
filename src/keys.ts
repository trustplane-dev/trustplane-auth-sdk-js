import { KeyObject, createHash, randomBytes } from "node:crypto";
import { ed25519PrivateKeyFromSeed } from "./signing.js";
import { rawEd25519PublicKey } from "./passport.js";

export interface LocalEd25519Key {
  privateKey: KeyObject;
  privateKeyB64URL: string;
  publicKeyB64URL: string;
  fingerprintSHA256: string;
  keyBinding: "software";
}

export function ed25519PrivateKeyFromBase64URL(value: string): KeyObject {
  const canonical = value.trim();
  if (!/^[A-Za-z0-9_-]+$/.test(canonical)) throw new Error("invalid_private_key_base64url");
  const decoded = Buffer.from(canonical, "base64url");
  if (decoded.toString("base64url") !== canonical) throw new Error("non_canonical_private_key_base64url");
  if (decoded.byteLength === 32) return ed25519PrivateKeyFromSeed(decoded);
  if (decoded.byteLength === 64) {
    const key = ed25519PrivateKeyFromSeed(decoded.subarray(0, 32));
    if (!rawEd25519PublicKey(key).equals(decoded.subarray(32))) throw new Error("private_key_public_key_mismatch");
    return key;
  }
  throw new Error(`invalid_private_key_size: ${decoded.byteLength}`);
}

export function exportLocalEd25519Key(privateKey: KeyObject): LocalEd25519Key {
  const pkcs8 = Buffer.from(privateKey.export({ format: "der", type: "pkcs8" }));
  const seed = pkcs8.subarray(pkcs8.length - 32);
  const publicKey = rawEd25519PublicKey(privateKey);
  const cliPrivateKey = Buffer.concat([seed, publicKey]);
  return {
    privateKey,
    privateKeyB64URL: cliPrivateKey.toString("base64url"),
    publicKeyB64URL: publicKey.toString("base64url"),
    fingerprintSHA256: `sha256:${createHash("sha256").update(publicKey).digest("hex")}`,
    keyBinding: "software"
  };
}

export function generateLocalEd25519Key(): LocalEd25519Key {
  return exportLocalEd25519Key(ed25519PrivateKeyFromSeed(randomBytes(32)));
}
