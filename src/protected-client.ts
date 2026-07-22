import { KeyObject, randomBytes as cryptoRandomBytes } from "node:crypto";
import { issuePassport, type IssuedPassport } from "./passport.js";
import { profileMatches, validateConcreteRequestPath, validateSigningProfile, type SigningProfile } from "./profile.js";
import { signRequest } from "./signing.js";
import {
  HeaderAuthorization,
  HeaderBodySHA256,
  HeaderNonce,
  HeaderProof,
  HeaderTranscriptSHA256,
  type Header
} from "./transcript.js";

const reservedHeaders = [HeaderAuthorization, HeaderBodySHA256, HeaderNonce, HeaderProof, HeaderTranscriptSHA256];

export interface ProtectedClientOptions {
  profile: SigningProfile;
  privateKey: KeyObject;
  fetch?: typeof globalThis.fetch;
  passportTTLSeconds?: number;
  now?: () => Date;
  randomBytes?: (size: number) => Uint8Array;
}

export interface PreparedRequest {
  request: Request;
  passport: IssuedPassport;
  transcriptSHA256: string;
  bodySHA256: string;
  canonicalLines: string[];
}

export class ProtectedClient {
  readonly profile: SigningProfile;
  readonly privateKey: KeyObject;
  private readonly fetcher: typeof globalThis.fetch;
  private readonly passportTTLSeconds: number | undefined;
  private readonly clock: () => Date;
  private readonly random: (size: number) => Uint8Array;

  constructor(options: ProtectedClientOptions) {
    validateSigningProfile(options.profile);
    this.profile = options.profile;
    this.privateKey = options.privateKey;
    this.fetcher = options.fetch ?? globalThis.fetch;
    this.passportTTLSeconds = options.passportTTLSeconds;
    this.clock = options.now ?? (() => new Date());
    this.random = options.randomBytes ?? cryptoRandomBytes;
  }

  prepare(method: string, pathAndQuery = "", body?: BodyInit | Uint8Array, headers?: HeadersInit): PreparedRequest {
    method = method.trim().toUpperCase();
    const bodyBytes = body === undefined ? new Uint8Array() : bodyToBytes(body);
    if ((method === "GET" || method === "HEAD") && bodyBytes.byteLength !== 0) throw new Error("request_body_not_allowed_for_method");
    const target = new URL(this.profile.requestBaseURL);
    let rawTarget = pathAndQuery || this.profile.routePath;
    if (rawTarget.startsWith("?")) rawTarget = `${this.profile.routePath}${rawTarget}`;
    const reference = new URL(rawTarget, "https://relative.invalid");
    if (reference.origin !== "https://relative.invalid") throw new Error("absolute_request_target_not_allowed");
    if (reference.hash !== "") throw new Error("invalid_request_path");
    validateConcreteRequestPath(reference.pathname, rawTarget.split(/[?#]/, 1)[0] ?? "");
    target.pathname = reference.pathname;
    target.search = reference.search;
    if (!profileMatches(this.profile, method, target.pathname)) throw new Error("request_outside_signing_profile");
    const outputHeaders = new Headers(headers);
    for (const name of reservedHeaders) if (outputHeaders.has(name)) throw new Error("reserved_trustplane_header");
    const nonce = Buffer.from(this.random(16)).toString("hex");
    outputHeaders.set(HeaderNonce, nonce);
    const proofHeaders: Header[] = [];
    const covered: string[] = [];
    outputHeaders.forEach((value, name) => { proofHeaders.push({ name, value }); covered.push(name.toLowerCase()); });
    covered.sort();
    const now = this.clock();
    const passportInput = {
      issuer: this.profile.issuer, subject: this.profile.subject, audience: this.profile.audience,
      trustDomain: this.profile.trustDomain, keyId: this.profile.keyId, privateKey: this.privateKey,
      now, randomBytes: this.random,
      ...(this.passportTTLSeconds === undefined ? {} : { ttlSeconds: this.passportTTLSeconds })
    };
    const passport = issuePassport(passportInput);
    const signed = signRequest({
      passportToken: passport.token,
      privateKey: this.privateKey,
      request: {
        method, scheme: target.protocol.slice(0, -1), authority: target.host, path: target.pathname,
        rawQuery: target.search.slice(1), audience: this.profile.audience, routeId: this.profile.routeId,
        contentEncoding: outputHeaders.get("content-encoding") ?? "identity", body: bodyBytes,
        headers: proofHeaders, headerAllowList: covered, nonce
      }
    });
    for (const [name, value] of Object.entries(signed.headers)) outputHeaders.set(name, value);
    const requestInit: RequestInit = { method, headers: outputHeaders, redirect: "manual" };
    if (body !== undefined && method !== "GET" && method !== "HEAD") requestInit.body = body as BodyInit;
    return {
      request: new Request(target, requestInit), passport,
      transcriptSHA256: signed.transcriptSHA256, bodySHA256: signed.bodySHA256,
      canonicalLines: [...signed.canonicalLines]
    };
  }

  async request(method: string, pathAndQuery = "", body?: BodyInit | Uint8Array, headers?: HeadersInit): Promise<Response> {
    return this.fetcher(this.prepare(method, pathAndQuery, body, headers).request);
  }
}

function bodyToBytes(body: BodyInit | Uint8Array): Uint8Array {
  if (typeof body === "string") return Buffer.from(body);
  if (body instanceof Uint8Array) return body;
  if (body instanceof URLSearchParams) return Buffer.from(body.toString());
  throw new Error("unsupported_synchronous_request_body");
}
