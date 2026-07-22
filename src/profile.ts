export interface ControlSigningProfile {
  state: string;
  reason: string;
  key_origin: string;
  key_expires_at?: string;
  runtime_activation_status?: string;
  target_distribution_target_id?: string;
  auth_site_url?: string;
  request_base_url?: string;
  environment_id: string;
  client_id: string;
  client_key_id: string;
  kid: string;
  subject: string;
  trust_domain?: string;
  issuer?: string;
  route_grant_id: string;
  api_id?: string;
  authoring_route_id?: string;
  canonical_route_id?: string;
  route_id?: string;
  route_match_type?: string;
  route_path?: string;
  method?: string;
  audience?: string;
  target_configuration_version?: number;
  sample_sign_command_template?: string;
  sample_curl_smoke_command_template?: string;
}

export interface SigningProfile {
  state: string;
  reason: string;
  keyOrigin: string;
  requestBaseURL: string;
  keyId: string;
  subject: string;
  trustDomain: string;
  issuer: string;
  routeId: string;
  canonicalRouteId: string;
  routeMatchType: "Exact" | "PathPrefix";
  routePath: string;
  method: string;
  audience: string;
  control: ControlSigningProfile;
}

export function parseSigningProfile(raw: ControlSigningProfile): SigningProfile {
  const profile: SigningProfile = {
    state: text(raw.state),
    reason: text(raw.reason),
    keyOrigin: text(raw.key_origin),
    requestBaseURL: text(raw.request_base_url) || text(raw.auth_site_url),
    keyId: text(raw.kid),
    subject: text(raw.subject),
    trustDomain: text(raw.trust_domain),
    issuer: text(raw.issuer),
    routeId: text(raw.route_id),
    canonicalRouteId: text(raw.canonical_route_id),
    routeMatchType: text(raw.route_match_type) as "Exact" | "PathPrefix",
    routePath: text(raw.route_path),
    method: text(raw.method).toUpperCase(),
    audience: text(raw.audience),
    control: raw
  };
  validateSigningProfile(profile);
  return profile;
}

export function validateSigningProfile(profile: SigningProfile): void {
  if (profile.state !== "active") throw new Error(profile.reason ? `signing_profile_unavailable: ${profile.reason}` : "signing_profile_unavailable");
  const required: Record<string, string> = {
    request_base_url: profile.requestBaseURL,
    kid: profile.keyId,
    subject: profile.subject,
    trust_domain: profile.trustDomain,
    issuer: profile.issuer,
    route_id: profile.routeId,
    route_path: profile.routePath,
    method: profile.method,
    audience: profile.audience
  };
  for (const [name, value] of Object.entries(required)) if (value === "") throw new Error(`signing_profile_missing_${name}`);
  if (profile.canonicalRouteId !== "" && profile.canonicalRouteId !== profile.routeId) throw new Error("signing_profile_route_id_mismatch");
  if (profile.routeMatchType !== "Exact" && profile.routeMatchType !== "PathPrefix") throw new Error("signing_profile_invalid_route_match_type");
  let base: URL;
  try { base = new URL(profile.requestBaseURL); } catch { throw new Error("signing_profile_invalid_request_base_url"); }
  if (base.protocol !== "https:" && base.protocol !== "http:") throw new Error("signing_profile_invalid_request_scheme");
  if (base.username !== "" || base.password !== "" || base.search !== "" || base.hash !== "") throw new Error("signing_profile_invalid_request_base_url");
}

export function profileMatches(profile: SigningProfile, method: string, path: string): boolean {
  if (method.trim().toUpperCase() !== profile.method) return false;
  const template = profile.routePath.trim();
  if (profile.routeMatchType === "PathPrefix") {
    if (template === "/") return path.startsWith("/");
    const prefix = template.replace(/\/+$/, "");
    return path === prefix || path.startsWith(`${prefix}/`);
  }
  if (!template.includes("{")) return path === template;
  const expected = template.replace(/^\/+|\/+$/g, "").split("/");
  const actual = path.replace(/^\/+|\/+$/g, "").split("/");
  return expected.length === actual.length && expected.every((part, index) => {
    if (part.startsWith("{") && part.endsWith("}") && part.length > 2) return (actual[index] ?? "") !== "";
    return part === actual[index];
  });
}

export function validateConcreteRequestPath(path: string, rawPath = path): void {
  if (!path.startsWith("/") || !rawPath.startsWith("/")) throw new Error("unsafe_request_path");
  if (path !== "/" && (path.endsWith("/") || rawPath.endsWith("/"))) throw new Error("unsafe_request_path");
  if (path.includes("//") || rawPath.includes("//") || path.includes("\\") || rawPath.includes("\\") || rawPath.includes("%")) throw new Error("unsafe_request_path");
  for (const candidate of [path, rawPath]) for (const segment of candidate.slice(1).split("/")) if (segment === "." || segment === ".." || segment.includes("{") || segment.includes("}")) throw new Error("unsafe_request_path");
}

function text(value: unknown): string { return typeof value === "string" ? value.trim() : ""; }
