# ONOMARK — Remote MCP Server

The hosted Model Context Protocol (MCP) endpoint for **ONOMARK**: trademark checks and European business validations, as tools for AI agents. No install — point your MCP client at the URL.

**Endpoint**

```
https://nqnqpbusjrsartwjfznu.supabase.co/functions/v1/onomark-mcp
```

Transport: Streamable HTTP (stateless). Protocol versions: 2025-06-18, 2025-03-26, 2024-11-05.

Prefer to run it locally over stdio? See [onomark-mcp](https://github.com/infobeingeniis-cpu/onomark-mcp).

## Tools

| Tool | What it does | Cost |
|---|---|---|
| `trademark_search` | Check a brand name against nine trademark registers — the US & EU queried live, and Canada, Singapore, Brazil, Chile, Colombia, Peru and Ecuador from ONOMARK's own register databases, each with its coverage note: verdict (`conflict` / `high_risk` / `review` / `clear`), matches and a plain-language risk explanation. | 100 → 50 credits by monthly volume |
| `trademark_logo_check` | Compare your logo with the official logos of conflicting registered marks (US/EU): image reference, estimated similarity, OCR text. An automatic estimate, not a legal ruling. | 200 credits |
| `validate_vat` | EU VAT number against the official consultation service, with consultation number when you provide your own VAT as requester. | 1 credit |
| `validate_iban` | IBAN structure (ISO 13616, mod-97, country, SEPA zone). | 1 credit |
| `validate_email` | Email format + domain mail servers (MX). Mailbox existence is never claimed. | 1 credit |
| `sme_bundle` | VAT + IBAN + email + registered company data in one call, for onboarding and invoicing flows. | 20 credits |

Calls are charged to your ONOMARK account's prepaid credits. Paid credits never expire; every account starts with **25 free trial credits, no card**: [developer panel](https://onomark.com/developers/panel/).

## Connect

### Option A — API key (any MCP client that can send a header)

Get a key in the [developer panel](https://onomark.com/developers/panel/) and configure your client with the endpoint URL plus the header:

```json
{
  "mcpServers": {
    "onomark": {
      "url": "https://nqnqpbusjrsartwjfznu.supabase.co/functions/v1/onomark-mcp",
      "headers": { "Authorization": "Bearer onmk_YOUR_KEY" }
    }
  }
}
```

(`x-api-key: onmk_...` works too.) Discovery (`initialize`, `tools/list`) is open; calling a tool without a valid credential answers `401` with the OAuth discovery challenge.

### Option B — OAuth 2.1 (Claude, ChatGPT and other directory clients)

The server is an OAuth 2.1 protected resource with dynamic client registration and PKCE (S256):

- Protected resource metadata: `<endpoint>/.well-known/oauth-protected-resource`
- Authorization server metadata: `<endpoint>/.well-known/oauth-authorization-server`
- Registration: `<endpoint>/oauth/register` · Authorization: `<endpoint>/oauth/authorize` · Token: `<endpoint>/oauth/token` · Revocation: `<endpoint>/oauth/revoke`

Clicking **Connect** in your client opens the ONOMARK sign-in page; the issued access token (1 h, refreshable for 30 days) spends the credits of the account you signed in with. Disconnecting revokes the underlying key.

## How it works

`index.ts` in this repo is the exact source running in production (a Supabase Edge Function). It is a thin wrapper: it forwards each tool call, with your credential, to the ONOMARK API gateway — the same API documented at [onomark.com/developers](https://onomark.com/developers/) with its public [OpenAPI contract](https://github.com/infobeingeniis-cpu/onomark-api). Your key is never stored by the MCP layer; OAuth access tokens are ordinary account API keys whose hash lives in the same key store as panel-issued keys.

## Support

support@onomark.com · Docs: https://onomark.com/developers/

## License

MIT
