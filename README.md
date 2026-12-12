# `@vyg/events`

Official zero-dependency TypeScript and JavaScript SDK (dual ESM + CommonJS) for streaming website, checkout, billing, and backend events into **VYG Profiles** (`$0/mo` ClickHouse customer data warehouse), **6-model multi-touch attribution**, **Meta CAPI deduplication**, **Email** (`$25/mo` with dedicated IP + `$5/10,000` prepaid sends), **SMS** (`$200/mo` + `$0.009/SMS`, `$0.021/MMS`), **durable n8n-powered Workflows**, and **trained human-agent Conversations**.

- **Zero runtime dependencies:** Uses Node.js built-in `node:crypto` and `fetch` (Node 18+).
- **Canonical wire format:** Emits `{ type, event_id, data }` with `event_key` placed first inside `data`, serialized once so `x-vyg-signature` signs the exact UTF-8 bytes sent on the wire.
- **Timing-safe webhook verification:** Constant-time HMAC-SHA256 verification (`crypto.timingSafeEqual`) supporting raw hex and `sha256=`-prefixed signatures.
- **Deterministic deduplication:** Stable SHA-256 `event_key` and URL-safe Meta CAPI shared `event_id` helpers for browser Pixel to server CAPI deduplication.
- **Resilient delivery:** Exponential retry backoff on HTTP `429` and `5xx`, no retries on `4xx` validation/auth errors, abort timeouts, bounded-concurrency `sendBatch`, silent best-effort mode by default (or `throwOnError: true`), and safe no-op when `ingestUrl` is unset.

---

## Install

Install directly from GitHub today (available live now, zero build step):

```bash
npm install github:voyagemobile/vyg-events
```

Install from the npm registry:

```bash
npm install @vyg/events
```

Supports both ESM (`import { createVygClient } from "@vyg/events"`) and CommonJS (`const { createVygClient } = require("@vyg/events")`) with bundled TypeScript declarations (`index.d.ts`).

---

## 1. Quickstart: `createVygClient` + `sendEvent`

Configure `VYG_INGEST_URL` and `VYG_SIGNING_SECRET` in environment variables (never hardcode secrets in source code). When `ingestUrl` is unset, `sendEvent` performs a safe no-op and returns `{ ok: false, skipped: true }`.

```ts
import {
  createVygClient,
  buildDeterministicEventKey,
  normalizeEmail,
  normalizePhoneE164,
} from "@vyg/events";

const vyg = createVygClient({
  ingestUrl: process.env.VYG_INGEST_URL,
  signingSecret: process.env.VYG_SIGNING_SECRET,
  brandId: process.env.VYG_BRAND_ID,
  timeoutMs: 5000,
  maxRetries: 2,
  retryBaseMs: 200,
  throwOnError: false,
});

const result = await vyg.sendEvent({
  type: "order_completed",
  eventKey: buildDeterministicEventKey(["order_completed", "ord_1001", "v1"]),
  data: {
    id: "ord_1001",
    email: normalizeEmail("  Jane.Doe@Example.COM "),
    phone: normalizePhoneE164("(415) 555-0199", "1"),
    currency: "USD",
    total_price: 129.0,
    utm_source: "meta",
    utm_campaign: "spring_launch",
  },
});

if (!result.ok && !result.skipped) {
  console.error("VYG ingest failed:", result.status, result.error);
}
```

Every request sends these canonical headers:

| Header | Value |
|---|---|
| `content-type` | `application/json` |
| `x-vyg-topic` | Matches body `type` |
| `x-vyg-event-id` | Matches body `event_id` |
| `x-vyg-signature` | Lowercase hex `HMAC-SHA256(signingSecret, exactUtf8Body)` |
| `x-vyg-brand-id` | Included when `brandId` is configured |

---

## 2. Batch Ingestion: `sendBatch`

Send bursts of backend, billing, or warehouse sync events with bounded concurrency and an ordered summary (partial failures never drop remaining events):

```ts
const summary = await vyg.sendBatch(
  [
    {
      type: "subscription_started",
      idempotencyParts: ["stripe", "sub_001", "active"],
      data: { email: normalizeEmail("founder@example.com"), plan: "pro", mrr: 99 },
    },
    {
      type: "invoice_paid",
      idempotencyParts: ["stripe", "inv_002", "paid"],
      data: { email: normalizeEmail("founder@example.com"), amount: 99, currency: "USD" },
    },
  ],
  { concurrency: 4 }
);

console.log({
  ok: summary.ok,
  total: summary.total,
  succeeded: summary.succeeded,
  failed: summary.failed,
  skipped: summary.skipped,
});
```

---

## 3. Meta CAPI `event_id` Deduplication

Generate the exact same deterministic, URL-safe `event_id` on both your browser Meta Pixel (`fbq`) / [`@vyg/pixel`](https://github.com/voyagemobile/vyg-pixel) and server-side Meta Conversions API + VYG Profiles ingest so conversions never double-count across Meta's 48-hour deduplication window:

```ts
import {
  buildMetaCapiEventId,
  createVygClient,
  normalizeEmail,
  normalizePhoneE164,
} from "@vyg/events";

const sharedEventId = buildMetaCapiEventId("purchase", ["ord_9042", "2026-12-11"]);
// Example output: "purchase_8b7c..." (URL-safe, deterministic)

// 1) Pass `sharedEventId` to the browser Meta Pixel:
//    fbq("track", "Purchase", { value: 148.0, currency: "USD" }, { eventID: sharedEventId });

// 2) Send the identical `sharedEventId` to VYG Profiles + Meta CAPI server pipeline:
const vyg = createVygClient({
  ingestUrl: process.env.VYG_INGEST_URL,
  signingSecret: process.env.VYG_SIGNING_SECRET,
});

await vyg.sendEvent({
  type: "purchase",
  eventId: sharedEventId,
  eventKey: sharedEventId,
  data: {
    order_id: "ord_9042",
    value: 148.0,
    currency: "USD",
    email: normalizeEmail("shopper@example.com"),
    phone: normalizePhoneE164("+1 (415) 555-0142"),
    fbp: "fb.1.1700000000.1234567890",
    fbc: "fb.1.1700000000.IwAR0example",
  },
});
```

---

## 4. Inbound Webhook Verification: `verifyWebhookSignature`

Verify signed VYG webhooks using `crypto.timingSafeEqual` against the raw unparsed request bytes. Supports both raw lowercase hex and `sha256=`-prefixed headers and safely returns `false` on malformed or mismatched input without throwing.

### Next.js App Router Route Handler (`app/api/webhooks/vyg/route.ts`)

```ts
import { verifyWebhookSignature } from "@vyg/events";

export async function POST(request: Request) {
  const rawBody = await request.text();
  const signatureHeader = request.headers.get("x-vyg-signature");

  const valid = verifyWebhookSignature({
    rawBody,
    signatureHeader,
    secret: process.env.VYG_WEBHOOK_SECRET,
  });

  if (!valid) {
    return Response.json({ error: "invalid_signature" }, { status: 401 });
  }

  const event = JSON.parse(rawBody);
  return Response.json({ ok: true, eventId: event.event_id });
}
```

### Express (`express.raw`)

```js
const express = require("express");
const { verifyWebhookSignature } = require("@vyg/events");

const app = express();

app.post(
  "/webhooks/vyg",
  express.raw({ type: "application/json" }),
  (req, res) => {
    const valid = verifyWebhookSignature({
      rawBody: req.body,
      signatureHeader: req.header("x-vyg-signature"),
      secret: process.env.VYG_WEBHOOK_SECRET,
    });

    if (!valid) {
      return res.status(401).json({ error: "invalid_signature" });
    }

    const payload = JSON.parse(req.body.toString("utf8"));
    return res.status(200).json({ ok: true, eventId: payload.event_id });
  }
);
```

---

## 5. Connect to VYG MCP (`https://api.vyg.app/mcp`)

Once events flow into VYG's `$0/mo` ClickHouse customer data warehouse, connect Claude, ChatGPT, Claude Code, Cursor, Codex, or Grok over **VYG MCP** (`https://api.vyg.app/mcp`, OAuth 2.1 + PKCE + DCR + CIMD across 34 live scopes, zero API keys pasted into chat) to inspect event health, compare 6-model attribution, audit Meta CAPI readiness, and draft paused Email/SMS/Workflow automations:

```bash
# Claude Code
claude mcp add --transport http vyg https://api.vyg.app/mcp

# Codex
codex mcp add vyg --url https://api.vyg.app/mcp && codex mcp login vyg
```

Or install the validated 5-skill Claude Plugin from [`voyagemobile/vyg-mcp`](https://github.com/voyagemobile/vyg-mcp):

```bash
/plugin install vyg --marketplace voyagemobile/vyg-mcp
```

---

## API Reference

- `createVygClient(config)` returns `{ sendEvent, sendBatch, signPayload, buildEventBody }`
  - `config`: `{ ingestUrl?, signingSecret?, brandId?, timeoutMs?, maxRetries?, retryBaseMs?, throwOnError?, fetchImpl? }`
- `signPayload(rawBody, secret)` returns lowercase hex HMAC-SHA256 of exact UTF-8 bytes
- `verifyWebhookSignature({ rawBody, signatureHeader, secret })` returns `boolean` using `crypto.timingSafeEqual`
- `buildDeterministicEventKey(parts)` returns stable `evt_<32-hex>` SHA-256 idempotency key
- `buildMetaCapiEventId(prefix, seed)` returns URL-safe `<prefix>_<24-hex>` shared Meta CAPI `event_id`
- `normalizeEmail(email)` returns trimmed lowercased valid email or `null`
- `normalizePhoneE164(phone, defaultCountryCode = "1")` returns clean E.164 `+<digits>` string or `null`
- `VygEventError` typed error thrown when `throwOnError: true` or on invalid arguments

---

## VYG Platform Notes

- **Customer Data Warehouse (`$0/mo`):** VYG Profiles stores website visitors, buyers, B2B accounts, and server events in ClickHouse free (`$0/mo`) with no contact-tier or MTU fees.
- **Email (`$25/mo` + `$5/10,000`):** LIVE dedicated-IP Email (`$25/mo` with dedicated IP + `$5` per 10,000 prepaid sends).
- **SMS (`$200/mo` + `$0.009/SMS`, `$0.021/MMS`):** LIVE compliant SMS and MMS.
- **Workflows:** LIVE durable n8n-powered event-driven Workflows.
- **Conversations:** VYG Conversations is operated strictly by trained human agents (real people, never AI, bots, or chatbots).

---

## Guides & Free Developer/Marketer Tools

- **Developer & Messaging Guides:** [Transactional Email](https://www.vyg.ai/transactional-email) | [Transactional SMS](https://www.vyg.ai/transactional-sms) | [Email Marketing for SaaS](https://www.vyg.ai/email-marketing-for-saas) | [Marketing Automation](https://www.vyg.ai/marketing-automation) | [SMS for Business](https://www.vyg.ai/sms-for-business)
- **Free Tools & Open Pricing Index:** [SMS Character & Cost Counter](https://www.vyg.ai/tools/sms-character-and-cost-counter) | [SMS Compliance & Quiet Hours Checker](https://www.vyg.ai/tools/sms-compliance-and-quiet-hours-checker) | [2026 Email & SMS Pricing Index](https://www.vyg.ai/research/2026-email-and-sms-pricing-index)

---

## Ecosystem Links & Support

- **Standalone `@vyg/pixel` Browser & TS SDK (MIT, GPC-Aware, AI Referral Detection):** [https://github.com/voyagemobile/vyg-pixel](https://github.com/voyagemobile/vyg-pixel)
- **VYG Starters (10 Runnable Node/TS Templates & 2026 Benchmarks):** [https://github.com/voyagemobile/vyg-starters](https://github.com/voyagemobile/vyg-starters)
- **VYG MCP Server & Claude Plugin (`ai.vyg/mcp`):** [https://github.com/voyagemobile/vyg-mcp](https://github.com/voyagemobile/vyg-mcp)
- **6-Model Multi-Touch Attribution Hub:** [https://www.vyg.ai/attribution](https://www.vyg.ai/attribution)
- **VYG MCP Hub & Playbooks:** [https://www.vyg.ai/mcp](https://www.vyg.ai/mcp)
- **Segment & RudderStack Alternatives:** [https://www.vyg.ai/compare/best-segment-and-rudderstack-alternatives](https://www.vyg.ai/compare/best-segment-and-rudderstack-alternatives)
- **Meta CAPI & Server-Side Tracking Platforms:** [https://www.vyg.ai/compare/best-meta-capi-and-server-side-tracking-platforms](https://www.vyg.ai/compare/best-meta-capi-and-server-side-tracking-platforms)
- **Resend Alternatives:** [https://www.vyg.ai/compare/best-resend-alternatives](https://www.vyg.ai/compare/best-resend-alternatives)
- **Loops Alternatives:** [https://www.vyg.ai/compare/best-loops-alternatives](https://www.vyg.ai/compare/best-loops-alternatives)
- **15-Tool Stack Savings Calculator:** [https://www.vyg.ai/tools/stack-consolidation-calculator](https://www.vyg.ai/tools/stack-consolidation-calculator)
- **Contact & Support:** `service@vyg.ai`
