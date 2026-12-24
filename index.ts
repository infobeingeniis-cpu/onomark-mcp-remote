// ── onomark-mcp — Servidor MCP REMOTO de ONOMARK (Streamable HTTP) ──
// Envoltorio fino del Model Context Protocol sobre la pasarela pública
// (onomark-gateway). No guarda claves: la credencial del usuario viaja
// en cada petición (Authorization: Bearer onmk_… o x-api-key) y se
// reenvía a la pasarela, que es quien cobra y responde.
//
// Dos vías de credencial, la misma pasarela:
//   1) Clave API directa del panel de desarrolladores (onmk_…).
//   2) OAuth 2.1 (PKCE S256 + registro dinámico de clientes) para los
//      directorios que no aceptan claves tecleadas (Claude, ChatGPT):
//      el token de acceso ES una clave normal de la cuenta (su hash vive
//      en api_keys como todas), emitida tras entrar con la cuenta de
//      ONOMARK; la capa OAuth solo gobierna emisión, caducidad (1 h) y
//      revocación, en las tablas mcp_oauth_* (RLS sin políticas: solo
//      entra el service role, es decir, esta función).
// Secretos: solo los inyectados por la plataforma (SUPABASE_URL /
// SUPABASE_SERVICE_ROLE_KEY). Ninguna clave de usuario se guarda aquí.

const BASE = "https://nqnqpbusjrsartwjfznu.supabase.co/functions/v1/onomark-mcp";
const GATEWAY = "https://nqnqpbusjrsartwjfznu.supabase.co/functions/v1/onomark-gateway";
const SB_URL = Deno.env.get("SUPABASE_URL")!;
const SB_SRK = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const SCOPE = "onomark";
const ACCESS_TTL_MS = 3600_000; // 1 hora
const REFRESH_TTL_MS = 30 * 86400_000; // 30 días
const CODE_TTL_MS = 600_000; // 10 minutos
const PROMO_CREDITS = 25;
const PROMO_DAYS = 15;
const PROTOCOLS = ["2025-06-18", "2025-03-26", "2024-11-05"];

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-api-key, content-type, mcp-session-id, mcp-protocol-version",
  "Access-Control-Allow-Methods": "POST, GET, DELETE, OPTIONS",
  "Access-Control-Expose-Headers": "Mcp-Session-Id, WWW-Authenticate",
};
const json = (b: unknown, s = 200, extra: Record<string, string> = {}) =>
  new Response(JSON.stringify(b), {
    status: s,
    headers: { ...cors, "Content-Type": "application/json", ...extra },
  });
const html = (body: string, s = 200) =>
  new Response(body, {
    status: s,
    headers: { ...cors, "Content-Type": "text/html; charset=utf-8" },
  });

async function sha256hex(text: string) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function randomToken(prefix: string) {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  const b64 = btoa(String.fromCharCode(...bytes)).replace(/[^a-zA-Z0-9]/g, "");
  return `${prefix}${b64}`;
}
function randomHex(bytes: number) {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}
function b64url(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function sha256b64url(text: string) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return b64url(new Uint8Array(buf));
}
function esc(s: string) {
  return s.replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));
}

async function rest(path: string, init: RequestInit = {}) {
  const r = await fetch(`${SB_URL}/rest/v1/${path}`, {
    ...init,
    headers: {
      apikey: SB_SRK, Authorization: `Bearer ${SB_SRK}`,
      "Content-Type": "application/json", Prefer: "return=representation",
      ...(init.headers ?? {}),
    },
  });
  const text = await r.text();
  if (!r.ok) throw new Error(`rest ${path}: ${r.status} ${text.slice(0, 200)}`);
  return text ? JSON.parse(text) : null;
}
async function rpc(fn: string, args: Record<string, unknown>) {
  const r = await fetch(`${SB_URL}/rest/v1/rpc/${fn}`, {
    method: "POST",
    headers: { apikey: SB_SRK, Authorization: `Bearer ${SB_SRK}`, "Content-Type": "application/json" },
    body: JSON.stringify(args),
  });
  if (!r.ok) throw new Error(`rpc ${fn}: ${r.status}`);
  return await r.json();
}

// ── Contraseñas: la MISMA verificación que onomark-account ──────────
// (PBKDF2-HMAC-SHA256, formato pbkdf2$iter$sal$hash en account_credentials)
function b64(bytes: Uint8Array) { return btoa(String.fromCharCode(...bytes)); }
function unb64(s: string) { return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); }
async function pbkdf2(password: string, salt: Uint8Array, iter: number) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, key, 256);
  return new Uint8Array(bits);
}
function timingSafeEqBytes(a: Uint8Array, b: Uint8Array) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
async function verifyPassword(password: string, stored: string) {
  const parts = String(stored).split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const iter = Number(parts[1]);
  if (!iter || iter < 10000 || iter > 2000000) return false;
  const got = await pbkdf2(password, unb64(parts[2]), iter);
  return timingSafeEqBytes(got, unb64(parts[3]));
}

// ── Herramientas (las mismas 6 de la pasarela, vía el MCP local) ────
const TOOLS = [
  {
    name: "trademark_search",
    title: "Trademark search (9 registers)",
    description:
      "Check a brand name against nine trademark registers: the United States and the European Union are queried live; Canada, Singapore, Brazil, Chile, Colombia, Peru and Ecuador are answered from ONOMARK's own register databases, each with its own coverage note (complete, partial or degraded). Returns a verdict (conflict, high_risk, review or clear), up to 10 matching trademarks per register sorted by similarity, and a plain-language explanation of the risk. Costs credits by monthly volume: 100 for the first 500 trademark calls in a month, 75 up to 2,000, then 50.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", minLength: 2, description: "The name to examine." },
        countries: {
          type: "array",
          items: { type: "string", enum: ["US", "EU", "CA", "SG", "BR", "CL", "CO", "PE", "EC"] },
          description: "Registers to search (US and EU live; CA, SG, BR, CL, CO, PE and EC from ONOMARK's own databases). Defaults to US and CA.",
        },
        limit: { type: "integer", minimum: 1, maximum: 10, description: "Max matches to return (default 10)." },
      },
      required: ["name"],
    },
    path: "/v1/trademarks/search",
  },
  {
    name: "trademark_logo_check",
    title: "Logo comparison (US & EU)",
    description:
      "Compare a logo against the official logos of conflicting registered trademarks in the US or the EU: returns each conflicting mark's official logo image reference, an estimated visual similarity and the text read by OCR in both logos. Costs 200 credits. The similarity is an automatic estimate, not a legal determination. Requires the logo as base64-encoded PNG/JPEG (about 1 MB at most). Markets without a verified official logo source are rejected before charging, with the real coverage stated.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", minLength: 2, description: "The brand name to examine." },
        market: { type: "string", enum: ["US", "EU"], description: "Register whose official logos are compared." },
        logo_base64: { type: "string", description: "The user's logo image, base64-encoded (PNG or JPEG)." },
      },
      required: ["name", "market", "logo_base64"],
    },
    path: "/v1/trademarks/logo-check",
  },
  {
    name: "validate_vat",
    title: "EU VAT number validation",
    description:
      "Validate an EU VAT number against the official consultation service. Returns validity, the registered company name and address. Provide requester_country_code and requester_vat_number (your own real VAT number) to also receive the official consultation number. Costs 1 credit.",
    inputSchema: {
      type: "object",
      properties: {
        country_code: { type: "string", description: "EU member state code, e.g. IE, DE, ES." },
        vat_number: { type: "string", description: "The VAT number without the country prefix." },
        requester_country_code: { type: "string", description: "Optional. Your own country code." },
        requester_vat_number: { type: "string", description: "Optional. Your own real VAT number." },
      },
      required: ["country_code", "vat_number"],
    },
    path: "/v1/validate/vat",
  },
  {
    name: "validate_iban",
    title: "IBAN validation",
    description:
      "Validate an IBAN's structure (ISO 13616, mod-97 check digits, country, SEPA zone). Costs 1 credit.",
    inputSchema: {
      type: "object",
      properties: { iban: { type: "string", description: "IBAN, with or without spaces." } },
      required: ["iban"],
    },
    path: "/v1/validate/iban",
  },
  {
    name: "validate_email",
    title: "Email validation",
    description:
      "Check an email address's format and the domain's mail servers (MX). Mailbox existence is never claimed. Costs 1 credit.",
    inputSchema: {
      type: "object",
      properties: { email: { type: "string", format: "email", description: "The email address to check." } },
      required: ["email"],
    },
    path: "/v1/validate/email",
  },
  {
    name: "sme_bundle",
    title: "SME onboarding bundle",
    description:
      "SME combined check in one call: VAT validation with consultation number, IBAN structure, email checks and the company data attached to the VAT registration. For onboarding and invoicing flows. Costs 20 credits.",
    inputSchema: {
      type: "object",
      properties: {
        vat: {
          type: "object",
          properties: {
            country_code: { type: "string" },
            vat_number: { type: "string" },
            requester_country_code: { type: "string" },
            requester_vat_number: { type: "string" },
          },
          required: ["country_code", "vat_number"],
        },
        iban: { type: "string" },
        email: { type: "string", format: "email" },
      },
      required: ["vat", "iban", "email"],
    },
    path: "/v1/bundle/sme",
  },
];
const ANNOTATIONS = {
  readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true,
};

function gatewayArgs(tool: (typeof TOOLS)[number], args: Record<string, unknown>) {
  // La pasarela espera {name, country, logo}; el MCP público habla de
  // {name, market, logo_base64} (como el MCP local). Aquí se traduce.
  if (tool.name === "trademark_logo_check") {
    return {
      name: args.name,
      country: String(args.market ?? "US").toUpperCase(),
      logo: args.logo_base64,
    };
  }
  return args;
}

async function callGateway(
  tool: (typeof TOOLS)[number],
  args: Record<string, unknown>,
  token: string,
) {
  let resp: Response;
  try {
    resp = await fetch(GATEWAY + tool.path, {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": token },
      body: JSON.stringify(gatewayArgs(tool, args || {})),
    });
  } catch (e) {
    return {
      isError: true,
      text: "Could not reach the ONOMARK API: " + (e instanceof Error ? e.message : String(e)),
    };
  }
  const bodyText = await resp.text();
  let parsed: unknown;
  try { parsed = JSON.parse(bodyText); } catch { parsed = { raw: bodyText }; }
  return {
    isError: resp.status >= 400,
    text: JSON.stringify({ http_status: resp.status, ...(parsed as object) }, null, 2),
  };
}

// ── Credencial de la petición ────────────────────────────────────────
function extractToken(req: Request): string {
  const auth = (req.headers.get("authorization") ?? "").replace(/^Bearer\s+/i, "").trim();
  if (auth) return auth;
  return (req.headers.get("x-api-key") ?? "").trim();
}

// "none" = no venía credencial; "invalid" = venía pero no sirve
// (formato ajeno o token OAuth caducado/revocado); "ok" = puede pasar
// a la pasarela (una clave directa la juzga la propia pasarela).
async function checkToken(token: string): Promise<"none" | "invalid" | "ok"> {
  if (!token) return "none";
  if (!token.startsWith("onmk_")) return "invalid";
  const hash = await sha256hex(token);
  const rows = await rest(
    `mcp_oauth_tokens?key_hash=eq.${hash}&select=id,expires_at,revoked_at`).catch(() => []);
  if (rows?.length) {
    const t = rows[0];
    if (t.revoked_at || new Date(t.expires_at).getTime() < Date.now()) return "invalid";
  }
  return "ok";
}

function wwwAuthenticate(invalid = false) {
  return `Bearer resource_metadata="${BASE}/.well-known/oauth-protected-resource", scope="${SCOPE}"` +
    (invalid ? `, error="invalid_token"` : "");
}

// ── Transporte MCP (Streamable HTTP, sin estado; se emite un
// Mcp-Session-Id en initialize para los clientes que lo esperan) ─────
async function handleRpcMessage(
  msg: Record<string, unknown>,
  token: string,
  tokenState: "none" | "invalid" | "ok",
): Promise<{ kind: "notification" } | { kind: "reply"; body: unknown }> {
  const id = msg.id as string | number | undefined;
  const method = String(msg.method ?? "");
  const params = (msg.params ?? {}) as Record<string, unknown>;
  if (id === undefined || id === null) return { kind: "notification" };
  const reply = (result: unknown) => ({ kind: "reply" as const, body: { jsonrpc: "2.0", id, result } });
  const replyError = (code: number, message: string) =>
    ({ kind: "reply" as const, body: { jsonrpc: "2.0", id, error: { code, message } } });

  switch (method) {
    case "initialize": {
      const requested = String(params.protocolVersion ?? "");
      return reply({
        protocolVersion: PROTOCOLS.includes(requested) ? requested : PROTOCOLS[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: {
          name: "onomark-mcp",
          title: "ONOMARK — trademark checks and EU validations",
          version: "1.0.0",
        },
        instructions:
          "ONOMARK tools: trademark_search checks a name against nine trademark registers (US and EU live; Canada, Singapore, Brazil, Chile, Colombia, Peru and Ecuador from ONOMARK's own register databases, each with its coverage note); trademark_logo_check compares a logo with official logos of conflicting marks (US/EU); validate_vat, validate_iban and validate_email validate European business identifiers (1 credit each); sme_bundle runs VAT + IBAN + email + company in one call (20 credits). Calls are charged to the connected ONOMARK account's prepaid credits.",
      });
    }
    case "ping":
      return reply({});
    case "tools/list":
      return reply({
        tools: TOOLS.map((t) => ({
          name: t.name, title: t.title, description: t.description,
          inputSchema: t.inputSchema, annotations: ANNOTATIONS,
        })),
      });
    case "tools/call": {
      if (tokenState !== "ok") {
        return replyError(-32001,
          "Authentication required. Connect with OAuth, or send your ONOMARK API key (onmk_…) as a Bearer token. Get a free key (25 trial credits, no card) at https://onomark.com/developers/panel/");
      }
      const tool = TOOLS.find((t) => t.name === String(params.name ?? ""));
      if (!tool) return replyError(-32602, "Unknown tool: " + String(params.name ?? ""));
      const res = await callGateway(
        tool, (params.arguments ?? {}) as Record<string, unknown>, token);
      return reply({ content: [{ type: "text", text: res.text }], isError: res.isError });
    }
    default:
      return replyError(-32601, "Method not found: " + method);
  }
}

async function handleMcp(req: Request): Promise<Response> {
  const accept = req.headers.get("accept") ?? "";
  if (req.method === "GET") {
    if (accept.includes("text/html")) return html(landingPage());
    // Sin flujo SSE del servidor: 405, como permite el transporte.
    return json({ error: "method_not_allowed", detail: "This MCP server is stateless; send JSON-RPC by POST." }, 405);
  }
  if (req.method === "DELETE") return json({}, 200); // cierre de sesión: sin estado, nada que cerrar
  if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);

  const raw = await req.text();
  if (raw.length > 2_100_000) return json({ error: "payload_too_large" }, 413);
  let payload: unknown;
  try { payload = JSON.parse(raw); } catch { return json({ error: "invalid_json" }, 400); }

  const token = extractToken(req);
  const isBatch = Array.isArray(payload);
  const messages = (isBatch ? payload : [payload]) as Record<string, unknown>[];
  const needsAuth = messages.some((m) => m.method === "tools/call");
  const tokenState = needsAuth ? await checkToken(token) : "ok";

  // Petición única sin credencial válida: 401 con el reto de
  // descubrimiento, que es lo que los clientes OAuth esperan.
  if (!isBatch && needsAuth && tokenState !== "ok") {
    return json(
      { error: tokenState === "none" ? "unauthorized" : "invalid_token" },
      401, { "WWW-Authenticate": wwwAuthenticate(tokenState === "invalid") });
  }

  const replies: unknown[] = [];
  let isInitialize = false;
  for (const m of messages) {
    if (m.method === "initialize") isInitialize = true;
    const r = await handleRpcMessage(m, token, tokenState);
    if (r.kind === "reply") replies.push(r.body);
  }
  if (!replies.length) return new Response(null, { status: 202, headers: { ...cors } });
  const headers: Record<string, string> = {};
  if (isInitialize) headers["Mcp-Session-Id"] = crypto.randomUUID();
  return json(isBatch ? replies : replies[0], 200, headers);
}

// ── OAuth 2.1: descubrimiento ────────────────────────────────────────
function protectedResourceMetadata() {
  return json({
    resource: BASE,
    authorization_servers: [BASE],
    scopes_supported: [SCOPE],
    bearer_methods_supported: ["header"],
    resource_name: "ONOMARK API",
    resource_documentation: "https://onomark.com/developers/",
  });
}
function authorizationServerMetadata() {
  return json({
    issuer: BASE,
    authorization_endpoint: `${BASE}/oauth/authorize`,
    token_endpoint: `${BASE}/oauth/token`,
    registration_endpoint: `${BASE}/oauth/register`,
    revocation_endpoint: `${BASE}/oauth/revoke`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: [SCOPE],
    service_documentation: "https://onomark.com/developers/",
  });
}

// ── OAuth: registro dinámico de clientes (RFC 7591, clientes
// públicos con PKCE; sin secreto, como piden Claude y ChatGPT) ──────
async function handleRegister(req: Request): Promise<Response> {
  let body: Record<string, unknown> = {};
  try { body = await req.json(); } catch { /* sigue vacío */ }
  const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris.map(String) : [];
  if (!redirectUris.length) {
    return json({ error: "invalid_redirect_uri", error_description: "redirect_uris is required." }, 400);
  }
  for (const u of redirectUris) {
    let ok = false;
    try {
      const url = new URL(u);
      ok = url.protocol === "https:" ||
        (url.protocol === "http:" && ["localhost", "127.0.0.1"].includes(url.hostname));
    } catch { ok = false; }
    if (!ok) {
      return json({ error: "invalid_redirect_uri", error_description: `Not allowed: ${u}` }, 400);
    }
  }
  const clientId = "onmc_" + randomHex(12);
  const clientName = String(body.client_name ?? "MCP client").slice(0, 80);
  await rest("mcp_oauth_clients", {
    method: "POST",
    body: JSON.stringify({
      client_id: clientId, client_name: clientName,
      redirect_uris: redirectUris,
    }),
  });
  return json({
    client_id: clientId,
    client_name: clientName,
    redirect_uris: redirectUris,
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    token_endpoint_auth_method: "none",
    scope: SCOPE,
  }, 201);
}

async function getClient(clientId: string) {
  const rows = await rest(
    `mcp_oauth_clients?client_id=eq.${encodeURIComponent(clientId)}&select=client_id,client_name,redirect_uris`)
    .catch(() => []);
  const client = rows?.[0] ?? null;
  if (client && typeof client.redirect_uris === "string") {
    try { client.redirect_uris = JSON.parse(client.redirect_uris); } catch { client.redirect_uris = []; }
  }
  return client;
}

// ── OAuth: la cuenta de API tras el correo (se crea si el usuario
// tiene cuenta ONOMARK pero nunca tocó la API: hereda la probada de
// 25 créditos/15 días, igual que al registrarse en el panel) ────────
async function resolveApiAccount(email: string): Promise<string> {
  const rows = await rest(
    `api_accounts?email=eq.${encodeURIComponent(email)}&select=id`).catch(() => []);
  if (rows?.length) return String(rows[0].id);
  const created = await rest("api_accounts", {
    method: "POST",
    body: JSON.stringify({
      email, name: email.split("@")[0],
      panel_token_hash: await sha256hex(randomToken("onmp_")),
    }),
  });
  const id = String(created[0].id);
  await rpc("api_credit", {
    p_account_id: id, p_credits: PROMO_CREDITS, p_type: "promo_grant",
    p_reason: `Welcome pack: ${PROMO_CREDITS} free credits (valid ${PROMO_DAYS} days)`,
    p_pack_id: null,
    p_expires_at: new Date(Date.now() + PROMO_DAYS * 86400_000).toISOString(),
  }).catch(() => null);
  return id;
}

// ── Páginas (marca ONOMARK: azul profundo + cian, limpias) ──────────
function pageShell(title: string, inner: string) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} — ONOMARK</title>
<style>
  body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#06203A;color:#EAF6FB;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;box-sizing:border-box}
  .card{background:#0A2C4E;border:1px solid rgba(34,211,238,.35);border-radius:16px;max-width:430px;width:100%;padding:32px;box-shadow:0 20px 60px rgba(0,0,0,.45)}
  .brand{font-weight:800;letter-spacing:.14em;font-size:20px}
  .brand span{color:#22D3EE}
  h1{font-size:20px;margin:14px 0 8px}
  p{color:#B9D4E2;line-height:1.55;font-size:14.5px}
  label{display:block;font-size:13px;color:#B9D4E2;margin:16px 0 6px}
  input{width:100%;box-sizing:border-box;padding:12px;border-radius:10px;border:1px solid rgba(185,212,226,.4);background:#06203A;color:#EAF6FB;font-size:15px}
  button{width:100%;margin-top:22px;padding:13px;border:0;border-radius:10px;background:#22D3EE;color:#04222E;font-weight:700;font-size:15.5px;cursor:pointer}
  .err{background:rgba(255,90,90,.12);border:1px solid rgba(255,90,90,.5);color:#FFD7D7;padding:10px 12px;border-radius:10px;font-size:14px;margin-top:14px}
  .small{font-size:12.5px;color:#7FA6BB;margin-top:18px}
  a{color:#22D3EE}
  code{background:#06203A;padding:2px 6px;border-radius:6px;font-size:12.5px}
</style></head><body><div class="card">
<div class="brand">ONO<span>MARK</span></div>
${inner}
</div></body></html>`;
}

function errorPage(title: string, message: string) {
  return pageShell(title, `<h1>${esc(title)}</h1><p>${esc(message)}</p>
<p class="small">Support: <a href="mailto:support@onomark.com">support@onomark.com</a></p>`);
}

function landingPage() {
  return pageShell("MCP server", `
<h1>ONOMARK MCP server</h1>
<p>Remote Model Context Protocol endpoint for ONOMARK: trademark checks for the US &amp; Canada, logo comparison (US/EU), and EU VAT, IBAN &amp; email validation — as tools for AI agents.</p>
<p><strong>Endpoint:</strong> <code>${BASE}</code></p>
<p>Connect with OAuth (the button flow in your MCP client), or send your API key as a header: <code>Authorization: Bearer onmk_…</code>. Get a free key (25 trial credits, no card) in the <a href="https://onomark.com/developers/panel/">developer panel</a>.</p>
<p class="small">Docs: <a href="https://onomark.com/developers/">onomark.com/developers</a> · Support: <a href="mailto:support@onomark.com">support@onomark.com</a></p>`);
}

// ── OAuth: autorización (login de la cuenta ONOMARK + consentimiento)
async function handleAuthorizeGet(url: URL): Promise<Response> {
  const q = url.searchParams;
  const clientId = q.get("client_id") ?? "";
  const redirectUri = q.get("redirect_uri") ?? "";
  const responseType = q.get("response_type") ?? "";
  const state = q.get("state") ?? "";
  const scope = q.get("scope") ?? SCOPE;
  const challenge = q.get("code_challenge") ?? "";
  const method = q.get("code_challenge_method") ?? "";
  const client = clientId ? await getClient(clientId) : null;
  if (!client) return html(errorPage("Unknown application", "This connection request names an application that is not registered with ONOMARK."), 400);
  const uris: string[] = Array.isArray(client.redirect_uris) ? client.redirect_uris : [];
  if (!uris.includes(redirectUri)) {
    return html(errorPage("Invalid return address", "The return address in this request does not match the one registered for this application. Nothing was connected."), 400);
  }
  if (responseType !== "code" || !challenge || (method && method !== "S256")) {
    const back = new URL(redirectUri);
    back.searchParams.set("error", "invalid_request");
    if (state) back.searchParams.set("state", state);
    return Response.redirect(back.toString(), 302);
  }
  const hidden = {
    client_id: clientId, redirect_uri: redirectUri, response_type: responseType,
    state, scope, code_challenge: challenge, code_challenge_method: "S256",
  };
  const hiddenHtml = Object.entries(hidden)
    .map(([k, v]) => `<input type="hidden" name="${k}" value="${esc(v)}">`).join("\n");
  return html(pageShell("Connect", `
<h1>Connect ${esc(String(client.client_name ?? "this application"))} to ONOMARK</h1>
<p>Sign in with your ONOMARK account. The application will be able to run API checks charged to your account's credits — trademark searches, logo comparisons and validations — until you disconnect it.</p>
<form method="POST" action="${BASE}/oauth/authorize">
${hiddenHtml}
<label for="email">Email</label>
<input id="email" name="email" type="email" autocomplete="username" required>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Connect ONOMARK</button>
</form>
<p class="small">No ONOMARK account yet? Create one free at <a href="https://onomark.com/account/">onomark.com/account</a> — the developer panel includes 25 free trial credits. Support: <a href="mailto:support@onomark.com">support@onomark.com</a></p>`));
}

async function handleAuthorizePost(req: Request): Promise<Response> {
  const form = new URLSearchParams(await req.text());
  const clientId = form.get("client_id") ?? "";
  const redirectUri = form.get("redirect_uri") ?? "";
  const state = form.get("state") ?? "";
  const scope = form.get("scope") ?? SCOPE;
  const challenge = form.get("code_challenge") ?? "";
  const email = (form.get("email") ?? "").trim().toLowerCase();
  const password = form.get("password") ?? "";
  const client = clientId ? await getClient(clientId) : null;
  if (!client) return html(errorPage("Unknown application", "This connection request names an application that is not registered with ONOMARK."), 400);
  const uris: string[] = Array.isArray(client.redirect_uris) ? client.redirect_uris : [];
  if (!uris.includes(redirectUri) || !challenge) {
    return html(errorPage("Invalid request", "The connection request is incomplete or its return address does not match the registered one. Nothing was connected."), 400);
  }
  const fail = (msg: string) => html(pageShell("Connect", `
<h1>Connect ${esc(String(client.client_name ?? "this application"))}</h1>
<div class="err">${esc(msg)}</div>
<form method="POST" action="${BASE}/oauth/authorize">
<input type="hidden" name="client_id" value="${esc(clientId)}">
<input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
<input type="hidden" name="response_type" value="code">
<input type="hidden" name="state" value="${esc(state)}">
<input type="hidden" name="scope" value="${esc(scope)}">
<input type="hidden" name="code_challenge" value="${esc(challenge)}">
<input type="hidden" name="code_challenge_method" value="S256">
<label for="email">Email</label>
<input id="email" name="email" type="email" autocomplete="username" required>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Connect ONOMARK</button>
</form>
<p class="small">Support: <a href="mailto:support@onomark.com">support@onomark.com</a></p>`), 401);

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail("Enter a valid email address.");
  const enc = encodeURIComponent(email);
  const rows = await rest(
    `account_credentials?email=eq.${enc}&select=email,password_hash,failed_count,locked_until`).catch(() => []);
  const cred = rows?.[0];
  if (!cred) return fail("Email or password not recognised.");
  if (cred.locked_until && new Date(cred.locked_until).getTime() > Date.now()) {
    return fail("Too many attempts. Wait 15 minutes and try again.");
  }
  const okPw = await verifyPassword(password, String(cred.password_hash));
  if (!okPw) {
    const fails = Number(cred.failed_count ?? 0) + 1;
    const patch: Record<string, unknown> = { failed_count: fails, updated_at: new Date().toISOString() };
    if (fails >= 5) {
      patch.locked_until = new Date(Date.now() + 15 * 60_000).toISOString();
      patch.failed_count = 0;
    }
    await rest(`account_credentials?email=eq.${enc}`, {
      method: "PATCH", body: JSON.stringify(patch),
    }).catch(() => null);
    return fail("Email or password not recognised.");
  }
  await rest(`account_credentials?email=eq.${enc}`, {
    method: "PATCH",
    body: JSON.stringify({ failed_count: 0, locked_until: null, updated_at: new Date().toISOString() }),
  }).catch(() => null);

  const accountId = await resolveApiAccount(email);
  const code = randomHex(32);
  await rest("mcp_oauth_codes", {
    method: "POST",
    body: JSON.stringify({
      code_hash: await sha256hex(code), client_id: clientId, account_id: accountId,
      redirect_uri: redirectUri, code_challenge: challenge, scope,
      expires_at: new Date(Date.now() + CODE_TTL_MS).toISOString(),
    }),
  });
  const back = new URL(redirectUri);
  back.searchParams.set("code", code);
  if (state) back.searchParams.set("state", state);
  return Response.redirect(back.toString(), 302);
}

// ── OAuth: emisión de tokens ─────────────────────────────────────────
async function issueTokens(accountId: string, clientId: string, scope: string) {
  const access = randomToken("onmk_");
  const accessHash = await sha256hex(access);
  await rest("api_keys", {
    method: "POST",
    body: JSON.stringify({
      account_id: accountId, label: "MCP connector (OAuth)",
      key_prefix: access.slice(0, 12), key_hash: accessHash,
    }),
  });
  const refresh = randomToken("onmr_");
  await rest("mcp_oauth_tokens", {
    method: "POST",
    body: JSON.stringify({
      key_hash: accessHash, account_id: accountId, client_id: clientId, scope,
      refresh_hash: await sha256hex(refresh),
      expires_at: new Date(Date.now() + ACCESS_TTL_MS).toISOString(),
    }),
  });
  return json({
    access_token: access, token_type: "Bearer",
    expires_in: Math.floor(ACCESS_TTL_MS / 1000),
    refresh_token: refresh, scope,
  }, 200, { "Cache-Control": "no-store", Pragma: "no-cache" });
}

async function revokeByHash(hash: string) {
  const rows = await rest(
    `mcp_oauth_tokens?key_hash=eq.${hash}&select=id`).catch(() => []);
  if (rows?.length) {
    await rest(`mcp_oauth_tokens?key_hash=eq.${hash}`, {
      method: "PATCH", body: JSON.stringify({ revoked_at: new Date().toISOString() }),
    }).catch(() => null);
    await rest(`api_keys?key_hash=eq.${hash}`, {
      method: "PATCH", body: JSON.stringify({ revoked_at: new Date().toISOString() }),
    }).catch(() => null);
  }
}

function oauthError(error: string, description: string, status = 400) {
  return json({ error, error_description: description }, status,
    { "Cache-Control": "no-store", Pragma: "no-cache" });
}

async function handleToken(req: Request): Promise<Response> {
  const form = new URLSearchParams(await req.text());
  const grant = form.get("grant_type") ?? "";

  if (grant === "authorization_code") {
    const code = form.get("code") ?? "";
    const redirectUri = form.get("redirect_uri") ?? "";
    const clientId = form.get("client_id") ?? "";
    const verifier = form.get("code_verifier") ?? "";
    if (!code || !verifier) return oauthError("invalid_request", "code and code_verifier are required.");
    const hash = await sha256hex(code);
    const rows = await rest(
      `mcp_oauth_codes?code_hash=eq.${hash}&select=client_id,account_id,redirect_uri,code_challenge,scope,expires_at,used_at`)
      .catch(() => []);
    const row = rows?.[0];
    if (!row || row.used_at || new Date(row.expires_at).getTime() < Date.now()) {
      return oauthError("invalid_grant", "The code is invalid, used or expired.");
    }
    if (clientId && String(row.client_id) !== clientId) {
      return oauthError("invalid_grant", "client_id does not match the code.");
    }
    if (redirectUri && String(row.redirect_uri) !== redirectUri) {
      return oauthError("invalid_grant", "redirect_uri does not match the code.");
    }
    const computed = await sha256b64url(verifier);
    if (computed !== String(row.code_challenge)) {
      return oauthError("invalid_grant", "PKCE verification failed.");
    }
    await rest(`mcp_oauth_codes?code_hash=eq.${hash}`, {
      method: "PATCH", body: JSON.stringify({ used_at: new Date().toISOString() }),
    });
    return issueTokens(String(row.account_id), String(row.client_id), String(row.scope ?? SCOPE));
  }

  if (grant === "refresh_token") {
    const refresh = form.get("refresh_token") ?? "";
    if (!refresh) return oauthError("invalid_request", "refresh_token is required.");
    const hash = await sha256hex(refresh);
    const rows = await rest(
      `mcp_oauth_tokens?refresh_hash=eq.${hash}&select=key_hash,account_id,client_id,scope,revoked_at,created_at`)
      .catch(() => []);
    const row = rows?.[0];
    if (!row || row.revoked_at ||
        new Date(row.created_at).getTime() + REFRESH_TTL_MS < Date.now()) {
      return oauthError("invalid_grant", "The refresh token is invalid or expired.");
    }
    await revokeByHash(String(row.key_hash)); // rotación: el par viejo muere
    return issueTokens(String(row.account_id), String(row.client_id ?? ""), String(row.scope ?? SCOPE));
  }

  return oauthError("unsupported_grant_type", "Supported: authorization_code, refresh_token.");
}

async function handleRevoke(req: Request): Promise<Response> {
  const form = new URLSearchParams(await req.text());
  const token = form.get("token") ?? "";
  if (token) {
    const hash = await sha256hex(token);
    await revokeByHash(hash);
    const rows = await rest(
      `mcp_oauth_tokens?refresh_hash=eq.${hash}&select=key_hash`).catch(() => []);
    if (rows?.length) await revokeByHash(String(rows[0].key_hash));
  }
  return new Response(null, { status: 200, headers: { ...cors } });
}

// ── Enrutador ────────────────────────────────────────────────────────
Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  const url = new URL(req.url);
  const path = url.pathname.replace(/^\/onomark-mcp/, "") || "/";
  try {
    if (path === "/.well-known/oauth-protected-resource") return protectedResourceMetadata();
    if (path === "/.well-known/oauth-authorization-server") return authorizationServerMetadata();
    if (path === "/oauth/register" && req.method === "POST") return await handleRegister(req);
    if (path === "/oauth/authorize" && req.method === "GET") return await handleAuthorizeGet(url);
    if (path === "/oauth/authorize" && req.method === "POST") return await handleAuthorizePost(req);
    if (path === "/oauth/token" && req.method === "POST") return await handleToken(req);
    if (path === "/oauth/revoke" && req.method === "POST") return await handleRevoke(req);
    if (path === "/health") return json({ ok: true, service: "onomark-mcp", version: "1.0.0" });
    if (path === "/" || path === "/mcp") return await handleMcp(req);
    return json({ error: "not_found", path }, 404);
  } catch (e) {
    return json({ error: "internal_error", detail: String(e).slice(0, 200) }, 500);
  }
});
