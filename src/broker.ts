import { randomBytes } from "node:crypto";
import { createConnection } from "node:net";
import {
  HeaderAuthorization,
  HeaderBodySHA256,
  HeaderNonce,
  HeaderProof,
  HeaderTranscriptSHA256,
  QueryNormalizationRFC3986,
  SoftwareKeyBinding,
  bodySHA256,
  normalizeQueryRFC3986SortKeysValues,
  sha256Hex,
  type Header,
  type RequestInput
} from "./transcript.js";
import { validateConcreteRequestPath } from "./profile.js";

export const BrokerIPCV1Version = "trustplane-broker-ipc-v1";
export const BrokerIPCV1Kind = "broker_ipc_exchange";
export const BrokerProtocol = "local-json-ipc";
export const BrokerOperationIssue = "issue_request_bound_passport";

export interface BrokerRequestInput {
  requestId?: string;
  request: RequestInput;
  context?: Record<string, string>;
  selectedContextFields?: readonly string[];
  requestedKeyBinding?: string;
  acceptableKeyBindings?: readonly string[];
  allowSoftwareFallback?: boolean;
}

export interface BrokerRequest {
  request_id: string;
  protocol: string;
  operation: string;
  http: {
    method: string; scheme: string; authority: string; path: string; content_encoding: string;
    query: { raw: string; normalization: string; normalized: string; sha256: string };
    headers: { allow_list: string[]; selected: Array<{ name: string; value_sha256: string }> };
    audience: string; route_id: string; body_sha256: string; nonce: string;
  };
  ctx: { selected_fields: string[]; values: Record<string, string> };
  key_binding: { intent: string; requested_key_binding: string; acceptable_key_bindings: string[]; allow_software_fallback: boolean };
}

export interface PreparedBrokerRequest { request: BrokerRequest; rawHeaders: Record<string, string>; }
export interface BrokerResponse {
  request_id: string; accepted: boolean; status: string; reason_code: string; issued_at: number; expires_at: number;
  artifacts: null | { passport: { format: string; value: string; jti: string }; stamp: { format: string; value: string; transcript_sha256: string } };
  error: null | { code: string; message: string; retryable: boolean; details?: Record<string, string> };
}

export function buildBrokerRequest(input: BrokerRequestInput): PreparedBrokerRequest {
  const request = input.request;
  validateConcreteRequestPath((request.path ?? "").trim());
  const nonce = request.nonce?.trim() || randomBytes(16).toString("hex");
  const requestId = input.requestId?.trim() || `broker-client-${randomBytes(8).toString("hex")}`;
  const rawQuery = (request.rawQuery ?? "").trim().replace(/^\?/, "");
  const normalized = normalizeQueryRFC3986SortKeysValues(rawQuery);
  const rawHeaders: Record<string, string> = {};
  for (const header of request.headers ?? []) rawHeaders[header.name.trim().toLowerCase()] = header.value.trim();
  rawHeaders[HeaderNonce.toLowerCase()] = nonce;
  const allowList = canonicalNames(request.headerAllowList ?? Object.keys(rawHeaders));
  const selected = allowList.map((name) => {
    const value = rawHeaders[name]; if (value === undefined) throw new Error(`covered_header_missing: ${name}`);
    return { name, value_sha256: sha256Hex(value) };
  });
  const requestedKeyBinding = input.requestedKeyBinding?.trim() || SoftwareKeyBinding;
  const acceptable = input.acceptableKeyBindings === undefined || input.acceptableKeyBindings.length === 0 ? [requestedKeyBinding] : [...input.acceptableKeyBindings];
  const context = { ...(input.context ?? {}) };
  const selectedContextFields = input.selectedContextFields === undefined || input.selectedContextFields.length === 0 ? Object.keys(context).sort() : [...input.selectedContextFields];
  const result: BrokerRequest = {
    request_id: requestId, protocol: BrokerProtocol, operation: BrokerOperationIssue,
    http: {
      method: (request.method ?? "").trim().toUpperCase(), scheme: (request.scheme ?? "").trim().toLowerCase(), authority: (request.authority ?? "").trim().toLowerCase(), path: (request.path ?? "").trim(), content_encoding: request.contentEncoding?.trim().toLowerCase() || "identity",
      query: { raw: rawQuery, normalization: QueryNormalizationRFC3986, normalized, sha256: sha256Hex(normalized) },
      headers: { allow_list: allowList, selected }, audience: request.audience?.trim() ?? "", route_id: request.routeId?.trim() ?? "", body_sha256: request.bodySHA256?.trim() || bodySHA256(request.body), nonce
    },
    ctx: { selected_fields: selectedContextFields, values: context },
    key_binding: { intent: "route_policy_minimum", requested_key_binding: requestedKeyBinding, acceptable_key_bindings: acceptable, allow_software_fallback: input.allowSoftwareFallback ?? false }
  };
  for (const [name, value] of Object.entries({ method: result.http.method, scheme: result.http.scheme, authority: result.http.authority, path: result.http.path, audience: result.http.audience, route_id: result.http.route_id, nonce: result.http.nonce })) if (value === "") throw new Error(`missing_${name}`);
  return { request: result, rawHeaders };
}

export function brokerHeaders(prepared: PreparedBrokerRequest, response: BrokerResponse): Headers {
  if (!response.accepted || response.artifacts === null) throw new Error("broker_response_not_accepted");
  const { passport, stamp } = response.artifacts;
  if (passport.format !== "compact-jws" || passport.value.trim() === "" || passport.jti.trim() === "" || stamp.format !== "ed25519-transcript-v1" || stamp.value.trim() === "" || !/^[0-9a-f]{64}$/.test(stamp.transcript_sha256)) throw new Error("broker_response_invalid");
  const headers = new Headers();
  for (const [name, value] of Object.entries(prepared.rawHeaders)) if (name !== HeaderNonce.toLowerCase() && value.trim() !== "") headers.set(name, value);
  headers.set(HeaderAuthorization, `Bearer ${response.artifacts.passport.value}`);
  headers.set(HeaderProof, response.artifacts.stamp.value);
  headers.set(HeaderTranscriptSHA256, response.artifacts.stamp.transcript_sha256);
  headers.set(HeaderNonce, prepared.request.http.nonce);
  headers.set(HeaderBodySHA256, prepared.request.http.body_sha256);
  return headers;
}

export class BrokerClient {
  constructor(readonly socketPath: string, private readonly exchange?: (envelope: unknown) => Promise<BrokerResponse>, private readonly timeoutMs = 30_000) {
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new Error("invalid_broker_timeout");
  }
  async issue(prepared: PreparedBrokerRequest): Promise<BrokerResponse> {
    const envelope = { version: BrokerIPCV1Version, kind: BrokerIPCV1Kind, request: prepared.request };
    const response = this.exchange === undefined ? await socketExchange(this.socketPath, envelope, this.timeoutMs) : await this.exchange(envelope);
    if (response.request_id !== prepared.request.request_id) throw new Error("broker_response_request_id_mismatch");
    return response;
  }
}

function socketExchange(socketPath: string, envelope: unknown, timeoutMs: number): Promise<BrokerResponse> {
  if (socketPath.trim() === "") return Promise.reject(new Error("missing_socket_path"));
  return new Promise((resolve, reject) => {
    const socket = createConnection(socketPath); const chunks: Buffer[] = []; let size = 0;
    socket.setTimeout(timeoutMs, () => socket.destroy(new Error("broker_timeout")));
    socket.once("connect", () => socket.write(`${JSON.stringify(envelope)}\n`));
    socket.on("data", (chunk: Buffer) => { size += chunk.byteLength; if (size > 1_048_576) { socket.destroy(); reject(new Error("broker_response_too_large")); return; } chunks.push(chunk); });
    socket.once("end", () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")) as BrokerResponse); } catch { reject(new Error("broker_response_invalid")); } });
    socket.once("error", reject);
  });
}

function canonicalNames(values: readonly string[]): string[] { return [...new Set(values.map((value) => value.trim().toLowerCase()).filter(Boolean))].sort(); }
export type { Header };
