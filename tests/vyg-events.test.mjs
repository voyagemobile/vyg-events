import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, relative, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import * as esmApi from "../index.mjs";
import {
  VygEventError,
  buildDeterministicEventKey,
  buildMetaCapiEventId,
  createVygClient,
  normalizeEmail,
  normalizePhoneE164,
  signPayload,
  verifyWebhookSignature,
} from "../index.mjs";

const require = createRequire(import.meta.url);
const cjsApi = require("../index.cjs");

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SKIP_DIRS = new Set([".git", "node_modules", "coverage", "dist"]);

function walkFiles(dir) {
  const results = [];
  for (const entry of readdirSync(dir)) {
    if (SKIP_DIRS.has(entry)) {
      continue;
    }
    const full = join(dir, entry);
    const stat = statSync(full);
    if (stat.isDirectory()) {
      results.push(...walkFiles(full));
    } else {
      results.push(full);
    }
  }
  return results;
}

describe("@vyg/events canonical signing and headers", () => {
  it("computes lowercase hex HMAC-SHA256 over exact UTF-8 bytes", () => {
    const rawBody = JSON.stringify({
      type: "order_completed",
      event_id: "evt_utf8_1",
      data: { event_key: "evt_utf8_1", customer: "Ren\u00e9e \u2605" },
    });
    const secret = "unit-test-signing-secret";
    const expected = createHmac("sha256", secret).update(Buffer.from(rawBody, "utf8")).digest("hex");

    const sigFromString = signPayload(rawBody, secret);
    const sigFromBuffer = signPayload(Buffer.from(rawBody, "utf8"), secret);
    const sigFromUint8 = signPayload(new TextEncoder().encode(rawBody), secret);

    assert.match(sigFromString, /^[0-9a-f]{64}$/);
    assert.equal(sigFromString, expected);
    assert.equal(sigFromBuffer, expected);
    assert.equal(sigFromUint8, expected);
  });

  it("throws VygEventError when signPayload receives empty secret or invalid body", () => {
    assert.throws(
      () => signPayload("{}", ""),
      (err) => err instanceof VygEventError && err.code === "INVALID_SECRET"
    );
    assert.throws(
      () => signPayload(/** @type {any} */ ({ not: "a string" }), "secret"),
      (err) => err instanceof VygEventError && err.code === "INVALID_RAW_BODY"
    );
  });

  it("builds canonical { type, event_id, data } body with event_key leading in data", () => {
    const client = createVygClient({ brandId: "brand_42" });
    const body = client.buildEventBody({
      type: "order_completed",
      eventId: "evt_custom_99",
      occurredAt: "2026-12-11T12:00:00.000Z",
      data: {
        email: "buyer@example.com",
        total_price: 89.5,
        event_key: "key_override_99",
      },
    });

    assert.deepEqual(Object.keys(body), ["type", "event_id", "data"]);
    assert.equal(body.type, "order_completed");
    assert.equal(body.event_id, "evt_custom_99");
    assert.equal(Object.keys(body.data)[0], "event_key");
    assert.equal(body.data.event_key, "key_override_99");
    assert.equal(body.data.brand_id, "brand_42");
    assert.equal(body.data.occurred_at, "2026-12-11T12:00:00.000Z");
    assert.equal(body.data.email, "buyer@example.com");
    assert.equal(body.data.total_price, 89.5);
  });

  it("sends exact serialized wire bytes with x-vyg-signature, x-vyg-topic, x-vyg-event-id, and x-vyg-brand-id", async () => {
    const secret = "webhook-secret-42";
    /** @type {Array<{ url: string, init: any }>} */
    const captured = [];

    const client = createVygClient({
      ingestUrl: "https://hook.vyg.app/custom/wh_123",
      signingSecret: secret,
      brandId: "brand_abc",
      fetchImpl: async (url, init) => {
        captured.push({ url: String(url), init });
        return {
          ok: true,
          status: 200,
          headers: { get: () => null },
          text: async () => JSON.stringify({ ok: true, custom_event_id: "ce_1" }),
        };
      },
    });

    const result = await client.sendEvent({
      type: "checkout_started",
      idempotencyParts: ["checkout", "chk_77", "v1"],
      data: { email: "shopper@example.com", cart_value: 64.0 },
    });

    assert.equal(result.ok, true);
    assert.equal(result.skipped, false);
    assert.equal(result.status, 200);
    assert.equal(result.attempts, 1);
    assert.equal(captured.length, 1);

    const { url, init } = captured[0];
    assert.equal(url, "https://hook.vyg.app/custom/wh_123");
    assert.equal(init.method, "POST");
    assert.equal(init.headers["content-type"], "application/json");
    assert.equal(init.headers["x-vyg-topic"], "checkout_started");
    assert.equal(init.headers["x-vyg-event-id"], result.eventId);
    assert.equal(init.headers["x-vyg-brand-id"], "brand_abc");
    assert.equal(init.headers["x-vyg-signature"], client.signPayload(init.body));

    const parsedBody = JSON.parse(init.body);
    assert.deepEqual(Object.keys(parsedBody), ["type", "event_id", "data"]);
    assert.equal(Object.keys(parsedBody.data)[0], "event_key");
    assert.equal(parsedBody.event_id, init.headers["x-vyg-event-id"]);
    assert.equal(parsedBody.type, init.headers["x-vyg-topic"]);
    assert.equal(
      verifyWebhookSignature({
        rawBody: init.body,
        signatureHeader: init.headers["x-vyg-signature"],
        secret,
      }),
      true
    );
  });

  it("supports client.signPayload with configured secret and explicit override secret", () => {
    const client = createVygClient({ signingSecret: "default-secret" });
    const raw = '{"ok":true}';
    assert.equal(client.signPayload(raw), signPayload(raw, "default-secret"));
    assert.equal(client.signPayload(raw, "other-secret"), signPayload(raw, "other-secret"));
  });

  it("omits x-vyg-signature when signingSecret is unset and supports per-event brandId and Date occurredAt", async () => {
    let capturedInit = null;
    const client = createVygClient({
      ingestUrl: "https://hook.vyg.app/custom/wh_unsigned",
      brandId: "brand_default",
      fetchImpl: async (_url, init) => {
        capturedInit = init;
        return {
          ok: true,
          status: 200,
          headers: { get: () => null },
          text: async () => "accepted",
        };
      },
    });

    const when = new Date("2026-12-11T15:30:00.000Z");
    const res = await client.sendEvent({
      type: "lead_created",
      brandId: "brand_override",
      occurredAt: when,
      data: { email: "lead@example.com" },
    });

    assert.equal(res.ok, true);
    assert.deepEqual(res.body, { raw: "accepted" });
    assert.equal(capturedInit.headers["x-vyg-signature"], undefined);
    assert.equal(capturedInit.headers["x-vyg-brand-id"], "brand_override");
    const parsed = JSON.parse(capturedInit.body);
    assert.equal(parsed.data.brand_id, "brand_override");
    assert.equal(parsed.data.occurred_at, "2026-12-11T15:30:00.000Z");
  });

  it("validates event type, data shape, and occurredAt in buildEventBody", () => {
    const client = createVygClient({});
    assert.throws(
      () => client.buildEventBody(/** @type {any} */ (null)),
      (err) => err instanceof VygEventError && err.code === "INVALID_EVENT"
    );
    assert.throws(
      () => client.buildEventBody({ type: "   " }),
      (err) => err instanceof VygEventError && err.code === "INVALID_EVENT_TYPE"
    );
    assert.throws(
      () => client.buildEventBody({ type: "order_completed", data: /** @type {any} */ ([]) }),
      (err) => err instanceof VygEventError && err.code === "INVALID_EVENT_DATA"
    );
    assert.throws(
      () => client.buildEventBody({ type: "order_completed", occurredAt: new Date("invalid") }),
      (err) => err instanceof VygEventError && err.code === "INVALID_OCCURRED_AT"
    );
    const epochBody = client.buildEventBody({
      type: "order_completed",
      occurredAt: Date.UTC(2026, 11, 11, 10, 0, 0),
    });
    assert.equal(epochBody.data.occurred_at, "2026-12-11T10:00:00.000Z");
  });
});

describe("@vyg/events timing-safe verifyWebhookSignature", () => {
  const secret = "vyg-webhook-test-secret";
  const rawBody = JSON.stringify({
    type: "order_cancelled",
    event_id: "evt_01",
    data: { event_key: "evt_01", id: "ord_1001" },
  });
  const validHex = signPayload(rawBody, secret);

  it("accepts valid raw lowercase hex signature", () => {
    assert.equal(
      verifyWebhookSignature({ rawBody, signatureHeader: validHex, secret }),
      true
    );
  });

  it("accepts valid sha256=-prefixed and uppercase hex signatures", () => {
    assert.equal(
      verifyWebhookSignature({ rawBody, signatureHeader: `sha256=${validHex}`, secret }),
      true
    );
    assert.equal(
      verifyWebhookSignature({ rawBody, signatureHeader: `SHA256=${validHex.toUpperCase()}`, secret }),
      true
    );
  });

  it("accepts Buffer and Uint8Array rawBody payloads", () => {
    assert.equal(
      verifyWebhookSignature({
        rawBody: Buffer.from(rawBody, "utf8"),
        signatureHeader: validHex,
        secret,
      }),
      true
    );
    assert.equal(
      verifyWebhookSignature({
        rawBody: new TextEncoder().encode(rawBody),
        signatureHeader: validHex,
        secret,
      }),
      true
    );
  });

  it("rejects tampered body and tampered signature", () => {
    assert.equal(
      verifyWebhookSignature({ rawBody: `${rawBody}\n`, signatureHeader: validHex, secret }),
      false
    );
    const flipped = `${validHex[0] === "a" ? "b" : "a"}${validHex.slice(1)}`;
    assert.equal(
      verifyWebhookSignature({ rawBody, signatureHeader: flipped, secret }),
      false
    );
  });

  it("rejects wrong secret, empty secret, wrong length, non-hex, and malformed inputs without throwing", () => {
    assert.equal(verifyWebhookSignature({ rawBody, signatureHeader: validHex, secret: "wrong" }), false);
    assert.equal(verifyWebhookSignature({ rawBody, signatureHeader: validHex, secret: "" }), false);
    assert.equal(verifyWebhookSignature({ rawBody, signatureHeader: validHex, secret: null }), false);
    assert.equal(verifyWebhookSignature({ rawBody, signatureHeader: validHex.slice(0, 62), secret }), false);
    assert.equal(verifyWebhookSignature({ rawBody, signatureHeader: `${validHex}ff`, secret }), false);
    assert.equal(verifyWebhookSignature({ rawBody, signatureHeader: "z".repeat(64), secret }), false);
    assert.equal(verifyWebhookSignature({ rawBody, signatureHeader: "", secret }), false);
    assert.equal(verifyWebhookSignature({ rawBody, signatureHeader: undefined, secret }), false);
    assert.equal(verifyWebhookSignature(/** @type {any} */ (null)), false);
    assert.equal(
      verifyWebhookSignature({ rawBody: /** @type {any} */ ({ bad: true }), signatureHeader: validHex, secret }),
      false
    );
  });
});

describe("@vyg/events retries, timeouts, throwOnError, and unset ingestUrl", () => {
  it("retries HTTP 429 with backoff and succeeds on subsequent attempt", async () => {
    let calls = 0;
    const timestamps = [];
    const client = createVygClient({
      ingestUrl: "https://hook.vyg.app/custom/wh_retry_429",
      signingSecret: "sec",
      maxRetries: 2,
      retryBaseMs: 15,
      fetchImpl: async () => {
        calls += 1;
        timestamps.push(Date.now());
        if (calls < 3) {
          return {
            ok: false,
            status: 429,
            headers: { get: () => null },
            text: async () => JSON.stringify({ error: "rate_limited" }),
          };
        }
        return {
          ok: true,
          status: 200,
          headers: { get: () => null },
          text: async () => JSON.stringify({ ok: true }),
        };
      },
    });

    const result = await client.sendEvent({ type: "page_viewed", data: { path: "/pricing" } });
    assert.equal(result.ok, true);
    assert.equal(result.status, 200);
    assert.equal(result.attempts, 3);
    assert.equal(calls, 3);
    assert.ok(timestamps[2] - timestamps[0] >= 25);
  });

  it("retries HTTP 500 and returns structured failure after exhausting maxRetries", async () => {
    let calls = 0;
    const client = createVygClient({
      ingestUrl: "https://hook.vyg.app/custom/wh_retry_500",
      maxRetries: 2,
      retryBaseMs: 5,
      fetchImpl: async () => {
        calls += 1;
        return {
          ok: false,
          status: 500,
          headers: { get: () => null },
          text: async () => JSON.stringify({ error: "internal_error" }),
        };
      },
    });

    const result = await client.sendEvent({ type: "order_completed", data: { id: "ord_500" } });
    assert.equal(calls, 3);
    assert.equal(result.ok, false);
    assert.equal(result.skipped, false);
    assert.equal(result.status, 500);
    assert.equal(result.attempts, 3);
    assert.match(String(result.error), /HTTP 500/);
  });

  it("does not retry HTTP 400 or 401 responses", async () => {
    for (const status of [400, 401]) {
      let calls = 0;
      const client = createVygClient({
        ingestUrl: "https://hook.vyg.app/custom/wh_no_retry",
        maxRetries: 3,
        retryBaseMs: 5,
        fetchImpl: async () => {
          calls += 1;
          return {
            ok: false,
            status,
            headers: { get: () => null },
            text: async () => JSON.stringify({ error: `client_${status}` }),
          };
        },
      });

      const result = await client.sendEvent({ type: "order_completed", data: { id: `ord_${status}` } });
      assert.equal(calls, 1);
      assert.equal(result.ok, false);
      assert.equal(result.status, status);
      assert.equal(result.attempts, 1);
    }
  });

  it("aborts hanging requests on timeoutMs and respects throwOnError", async () => {
    const hangingFetch = (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener("abort", () => {
          const err = new Error("The operation was aborted");
          err.name = "AbortError";
          reject(err);
        });
      });

    const silentClient = createVygClient({
      ingestUrl: "https://hook.vyg.app/custom/wh_timeout",
      timeoutMs: 25,
      maxRetries: 1,
      retryBaseMs: 5,
      throwOnError: false,
      fetchImpl: hangingFetch,
    });
    const silentRes = await silentClient.sendEvent({ type: "ping" });
    assert.equal(silentRes.ok, false);
    assert.equal(silentRes.status, null);
    assert.equal(silentRes.attempts, 2);
    assert.match(String(silentRes.error), /timed out/i);

    const strictClient = createVygClient({
      ingestUrl: "https://hook.vyg.app/custom/wh_timeout",
      timeoutMs: 25,
      maxRetries: 0,
      throwOnError: true,
      fetchImpl: hangingFetch,
    });
    await assert.rejects(
      () => strictClient.sendEvent({ type: "ping" }),
      (err) => err instanceof VygEventError && err.code === "TIMEOUT" && err.attempts === 1
    );
  });

  it("distinguishes silent best-effort mode from throwOnError: true on HTTP error", async () => {
    const failFetch = async () => ({
      ok: false,
      status: 401,
      headers: { get: () => null },
      text: async () => JSON.stringify({ error: "bad_signature" }),
    });

    const silentClient = createVygClient({
      ingestUrl: "https://hook.vyg.app/custom/wh_auth",
      throwOnError: false,
      fetchImpl: failFetch,
    });
    const silentResult = await silentClient.sendEvent({ type: "signup" });
    assert.equal(silentResult.ok, false);
    assert.equal(silentResult.status, 401);

    const strictClient = createVygClient({
      ingestUrl: "https://hook.vyg.app/custom/wh_auth",
      throwOnError: true,
      fetchImpl: failFetch,
    });
    await assert.rejects(
      () => strictClient.sendEvent({ type: "signup" }),
      (err) => err instanceof VygEventError && err.code === "HTTP_ERROR" && err.status === 401
    );
  });

  it("no-ops safely without calling fetch when ingestUrl is unset", async () => {
    let called = false;
    const client = createVygClient({
      ingestUrl: undefined,
      throwOnError: true,
      fetchImpl: async () => {
        called = true;
        throw new Error("should not be called");
      },
    });

    const single = await client.sendEvent({
      type: "order_completed",
      eventId: "evt_noop_1",
      data: { total: 10 },
    });
    assert.equal(called, false);
    assert.equal(single.ok, false);
    assert.equal(single.skipped, true);
    assert.equal(single.reason, "ingest_url_unset");
    assert.equal(single.attempts, 0);
    assert.equal(single.eventId, "evt_noop_1");

    const batch = await client.sendBatch([{ type: "a" }, { type: "b" }]);
    assert.equal(called, false);
    assert.equal(batch.ok, false);
    assert.equal(batch.total, 2);
    assert.equal(batch.succeeded, 0);
    assert.equal(batch.failed, 0);
    assert.equal(batch.skipped, 2);
  });

  it("honors Retry-After HTTP header on 429 responses", async () => {
    let calls = 0;
    const start = Date.now();
    const client = createVygClient({
      ingestUrl: "https://hook.vyg.app/custom/wh_retry_after",
      maxRetries: 1,
      retryBaseMs: 1,
      fetchImpl: async () => {
        calls += 1;
        if (calls === 1) {
          return {
            ok: false,
            status: 429,
            headers: { get: (name) => (name.toLowerCase() === "retry-after" ? "0.04" : null) },
            text: async () => JSON.stringify({ error: "slow_down" }),
          };
        }
        return {
          ok: true,
          status: 202,
          headers: { get: () => null },
          text: async () => JSON.stringify({ ok: true }),
        };
      },
    });

    const result = await client.sendEvent({ type: "rate_test" });
    const elapsed = Date.now() - start;
    assert.equal(result.ok, true);
    assert.equal(result.attempts, 2);
    assert.ok(elapsed >= 30);
  });

  it("retries transient network errors and throws NETWORK_ERROR when throwOnError is true", async () => {
    let calls = 0;
    const strictClient = createVygClient({
      ingestUrl: "https://hook.vyg.app/custom/wh_net",
      maxRetries: 1,
      retryBaseMs: 5,
      throwOnError: true,
      fetchImpl: async () => {
        calls += 1;
        throw new Error("socket hang up");
      },
    });

    await assert.rejects(
      () => strictClient.sendEvent({ type: "net_fail" }),
      (err) => err instanceof VygEventError && err.code === "NETWORK_ERROR" && err.attempts === 2
    );
    assert.equal(calls, 2);
  });
});

describe("@vyg/events sendBatch concurrency and partial failure summaries", () => {
  it("enforces bounded concurrency and preserves result order", async () => {
    let active = 0;
    let peakActive = 0;

    const client = createVygClient({
      ingestUrl: "https://hook.vyg.app/custom/wh_batch",
      fetchImpl: async (_url, init) => {
        active += 1;
        peakActive = Math.max(peakActive, active);
        const body = JSON.parse(init.body);
        const delay = body.data.delayMs ?? 10;
        await new Promise((r) => setTimeout(r, delay));
        active -= 1;
        return {
          ok: true,
          status: 200,
          headers: { get: () => null },
          text: async () => JSON.stringify({ index: body.data.index }),
        };
      },
    });

    const events = [
      { type: "batch_item", eventId: "evt_0", data: { index: 0, delayMs: 35 } },
      { type: "batch_item", eventId: "evt_1", data: { index: 1, delayMs: 5 } },
      { type: "batch_item", eventId: "evt_2", data: { index: 2, delayMs: 25 } },
      { type: "batch_item", eventId: "evt_3", data: { index: 3, delayMs: 5 } },
      { type: "batch_item", eventId: "evt_4", data: { index: 4, delayMs: 15 } },
      { type: "batch_item", eventId: "evt_5", data: { index: 5, delayMs: 5 } },
    ];

    const summary = await client.sendBatch(events, { concurrency: 2 });
    assert.equal(peakActive, 2);
    assert.equal(summary.ok, true);
    assert.equal(summary.total, 6);
    assert.equal(summary.succeeded, 6);
    assert.equal(summary.failed, 0);
    assert.equal(summary.skipped, 0);
    assert.deepEqual(
      summary.results.map((r) => r.eventId),
      ["evt_0", "evt_1", "evt_2", "evt_3", "evt_4", "evt_5"]
    );
  });

  it("produces accurate partial failure summary without aborting remaining events", async () => {
    const client = createVygClient({
      ingestUrl: "https://hook.vyg.app/custom/wh_partial",
      maxRetries: 0,
      throwOnError: true,
      fetchImpl: async (_url, init) => {
        const body = JSON.parse(init.body);
        if (body.event_id === "evt_bad_400") {
          return {
            ok: false,
            status: 400,
            headers: { get: () => null },
            text: async () => JSON.stringify({ error: "schema_error" }),
          };
        }
        if (body.event_id === "evt_bad_500") {
          return {
            ok: false,
            status: 500,
            headers: { get: () => null },
            text: async () => JSON.stringify({ error: "upstream_error" }),
          };
        }
        return {
          ok: true,
          status: 200,
          headers: { get: () => null },
          text: async () => JSON.stringify({ ok: true }),
        };
      },
    });

    const summary = await client.sendBatch(
      [
        { type: "order_completed", eventId: "evt_ok_1" },
        { type: "order_completed", eventId: "evt_bad_400" },
        { type: "order_completed", eventId: "evt_ok_2" },
        { type: "order_completed", eventId: "evt_bad_500" },
        { type: "" },
      ],
      { concurrency: 3 }
    );

    assert.equal(summary.ok, false);
    assert.equal(summary.total, 5);
    assert.equal(summary.succeeded, 2);
    assert.equal(summary.failed, 3);
    assert.equal(summary.skipped, 0);
    assert.equal(summary.results[0].ok, true);
    assert.equal(summary.results[1].status, 400);
    assert.equal(summary.results[2].ok, true);
    assert.equal(summary.results[3].status, 500);
    assert.equal(summary.results[4].ok, false);
    assert.match(String(summary.results[4].error), /Event type/i);
  });

  it("handles empty batch cleanly and rejects non-array batch input", async () => {
    const client = createVygClient({ ingestUrl: "https://hook.vyg.app/custom/wh_empty" });
    const summary = await client.sendBatch([]);
    assert.deepEqual(summary, {
      ok: true,
      total: 0,
      succeeded: 0,
      failed: 0,
      skipped: 0,
      results: [],
    });
    await assert.rejects(
      () => client.sendBatch(/** @type {any} */ ("not-an-array")),
      (err) => err instanceof VygEventError && err.code === "INVALID_EVENTS_ARRAY"
    );
  });
});

describe("@vyg/events idempotency, Meta CAPI, and identity normalization helpers", () => {
  it("buildDeterministicEventKey produces stable, collision-resistant keys", () => {
    const k1 = buildDeterministicEventKey(["order_completed", "ord_1001", new Date("2026-12-11T00:00:00.000Z")]);
    const k2 = buildDeterministicEventKey(["order_completed", "ord_1001", "2026-12-11T00:00:00.000Z", null, undefined, ""]);
    const k3 = buildDeterministicEventKey(["order_completed", "ord_1002", "2026-12-11T00:00:00.000Z"]);

    assert.match(k1, /^evt_[0-9a-f]{32}$/);
    assert.equal(k1, k2);
    assert.notEqual(k1, k3);

    // Delimiter collision safety
    assert.notEqual(
      buildDeterministicEventKey(["a|b", "c"]),
      buildDeterministicEventKey(["a", "b|c"])
    );

    assert.throws(
      () => buildDeterministicEventKey([null, undefined, "   "]),
      (err) => err instanceof VygEventError && err.code === "INVALID_KEY_PARTS"
    );
  });

  it("buildDeterministicEventKey accepts single primitive inputs", () => {
    const kStr = buildDeterministicEventKey("order_99");
    const kArr = buildDeterministicEventKey(["order_99"]);
    assert.equal(kStr, kArr);
    assert.match(buildDeterministicEventKey(12345), /^evt_[0-9a-f]{32}$/);
  });

  it("buildMetaCapiEventId builds deterministic URL-safe shared event_id values", () => {
    const browserId = buildMetaCapiEventId("Purchase", ["ord_7788", "2026-12-11"]);
    const serverId = buildMetaCapiEventId("  purchase ", ["ord_7788", "2026-12-11"]);
    const leadId = buildMetaCapiEventId("Lead", ["ord_7788", "2026-12-11"]);
    const otherSeed = buildMetaCapiEventId("Purchase", "ord_7789");

    assert.match(browserId, /^purchase_[0-9a-f]{24}$/);
    assert.equal(encodeURIComponent(browserId), browserId);
    assert.equal(browserId, serverId);
    assert.notEqual(browserId, leadId);
    assert.notEqual(browserId, otherSeed);

    assert.throws(
      () => buildMetaCapiEventId("Purchase", ""),
      (err) => err instanceof VygEventError && err.code === "INVALID_META_SEED"
    );
  });

  it("normalizeEmail trims, lowercases, and rejects invalid emails", () => {
    assert.equal(normalizeEmail("  Jane.Doe+promo@Example.COM "), "jane.doe+promo@example.com");
    assert.equal(normalizeEmail("founder@sub.example.com"), "founder@sub.example.com");

    for (const bad of [
      "",
      "   ",
      "not-an-email",
      "a@b",
      "a@.com",
      ".a@example.com",
      "a.@example.com",
      "a..b@example.com",
      "a@example..com",
      "user name@example.com",
      "a@b@example.com",
      null,
      undefined,
      12345,
    ]) {
      assert.equal(normalizeEmail(bad), null, `expected null for ${String(bad)}`);
    }
  });

  it("normalizePhoneE164 formats US and international phone numbers and rejects invalid ones", () => {
    assert.equal(normalizePhoneE164("(415) 555-0199"), "+14155550199");
    assert.equal(normalizePhoneE164("415.555.0199", "1"), "+14155550199");
    assert.equal(normalizePhoneE164("1-415-555-0199"), "+14155550199");
    assert.equal(normalizePhoneE164("+1 (415) 555-0199"), "+14155550199");
    assert.equal(normalizePhoneE164("+44 20 7946 0958"), "+442079460958");
    assert.equal(normalizePhoneE164("0044 20 7946 0958"), "+442079460958");
    assert.equal(normalizePhoneE164("07911 123456", "44"), "+447911123456");
    assert.equal(normalizePhoneE164("07911 123456", "+44"), "+447911123456");
    assert.equal(normalizePhoneE164("447911123456", "44"), "+447911123456");
    assert.equal(normalizePhoneE164(4155550199, "1"), "+14155550199");

    for (const bad of [
      "",
      "   ",
      "555-0199",
      "abc-555-0199",
      "+0123456789",
      "+1234567890123456",
      "12345",
      null,
      undefined,
      {},
    ]) {
      assert.equal(normalizePhoneE164(bad), null, `expected null for ${String(bad)}`);
    }
  });
});

describe("@vyg/events ESM and CommonJS export parity", () => {
  it("exports identical API keys and matching outputs between index.mjs and index.cjs", () => {
    const esmKeys = Object.keys(esmApi).sort();
    const cjsKeys = Object.keys(cjsApi).sort();
    assert.deepEqual(esmKeys, cjsKeys);
    assert.deepEqual(esmKeys, [
      "VygEventError",
      "buildDeterministicEventKey",
      "buildMetaCapiEventId",
      "createVygClient",
      "normalizeEmail",
      "normalizePhoneE164",
      "signPayload",
      "verifyWebhookSignature",
    ]);

    const sigEsm = esmApi.signPayload('{"hello":"vyg"}', "s3cr3t");
    const sigCjs = cjsApi.signPayload('{"hello":"vyg"}', "s3cr3t");
    assert.equal(sigEsm, sigCjs);
    assert.equal(
      cjsApi.verifyWebhookSignature({ rawBody: '{"hello":"vyg"}', signatureHeader: sigEsm, secret: "s3cr3t" }),
      true
    );
    assert.equal(
      esmApi.buildDeterministicEventKey(["order", "42"]),
      cjsApi.buildDeterministicEventKey(["order", "42"])
    );
    assert.equal(
      esmApi.buildMetaCapiEventId("purchase", "ord_42"),
      cjsApi.buildMetaCapiEventId("purchase", "ord_42")
    );
    assert.equal(esmApi.normalizeEmail(" Test@Example.COM "), cjsApi.normalizeEmail(" Test@Example.COM "));
    assert.equal(esmApi.normalizePhoneE164("(415) 555-0100"), cjsApi.normalizePhoneE164("(415) 555-0100"));
  });
});

describe("@vyg/events hard VYG copy and security policy gates", () => {
  const files = walkFiles(REPO_ROOT);

  it("contains zero em dashes or en dashes anywhere in the repository", () => {
    const violations = [];
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      if (text.includes("\u2014") || text.includes("\u2013")) {
        violations.push(relative(REPO_ROOT, file));
      }
    }
    assert.deepEqual(violations, []);
  });

  it("never uses CDP or customer data platform anywhere in the repository", () => {
    const violations = [];
    for (const file of files) {
      const rel = relative(REPO_ROOT, file);
      if (rel === "tests/vyg-events.test.mjs") {
        continue;
      }
      const text = readFileSync(file, "utf8");
      if (/\bCDP\b/i.test(text) || /customer\s+data\s+platform/i.test(text)) {
        violations.push(rel);
      }
    }
    assert.deepEqual(violations, []);
  });

  it("never describes VYG Conversations as AI, a bot, a chatbot, or automated", () => {
    const violations = [];
    const forbidden =
      /\b(?:ai[- ]powered|automated|chatbot|ai)\s+(?:vyg\s+)?conversations\b|\bconversations\s+(?:is|are)\s+(?:an?\s+)?(?:ai|bot|chatbot|automated)\b/i;
    for (const file of files) {
      const rel = relative(REPO_ROOT, file);
      if (rel === "tests/vyg-events.test.mjs") {
        continue;
      }
      const text = readFileSync(file, "utf8");
      if (forbidden.test(text)) {
        violations.push(rel);
      }
    }
    assert.deepEqual(violations, []);
  });

  it("never contains unapproved legacy brand claims", () => {
    const violations = [];
    const forbiddenClaims = [
      /550\+\s*brands/i,
      /\$455M/i,
      /22M\s+conversations/i,
      /pay\s+only\s+on\s+recovered\s+sales/i,
    ];
    for (const file of files) {
      const rel = relative(REPO_ROOT, file);
      if (rel === "tests/vyg-events.test.mjs") {
        continue;
      }
      const text = readFileSync(file, "utf8");
      for (const re of forbiddenClaims) {
        if (re.test(text)) {
          violations.push(`${rel} (${re.source})`);
        }
      }
    }
    assert.deepEqual(violations, []);
  });

  it("contains zero hardcoded secret-like key or token patterns", () => {
    const violations = [];
    const secretPattern =
      /(?:["']?[a-zA-Z0-9_]*(?:_key|_secret|_token)["']?\s*[:=]\s*["'][A-Za-z0-9_-]{24,}["']|\b(?:ghp|gho|sk_live|sk_test|whsec)_[A-Za-z0-9]{16,}\b)/;
    for (const file of files) {
      const rel = relative(REPO_ROOT, file);
      if (rel === "tests/vyg-events.test.mjs") {
        continue;
      }
      const text = readFileSync(file, "utf8");
      if (secretPattern.test(text)) {
        violations.push(rel);
      }
    }
    assert.deepEqual(violations, []);
  });

  it("includes all required VYG ecosystem cross-links in README.md", () => {
    const readme = readFileSync(join(REPO_ROOT, "README.md"), "utf8");
    const requiredUrls = [
      "https://www.vyg.ai/attribution",
      "https://www.vyg.ai/mcp",
      "https://www.vyg.ai/compare/best-segment-and-rudderstack-alternatives",
      "https://www.vyg.ai/compare/best-meta-capi-and-server-side-tracking-platforms",
      "https://www.vyg.ai/compare/best-resend-alternatives",
      "https://www.vyg.ai/compare/best-loops-alternatives",
      "https://www.vyg.ai/tools/stack-consolidation-calculator",
      "https://github.com/voyagemobile/vyg-starters",
      "https://github.com/voyagemobile/vyg-mcp",
      "https://api.vyg.app/mcp",
    ];
    for (const url of requiredUrls) {
      assert.ok(readme.includes(url), `README.md missing required cross-link: ${url}`);
    }
  });
});
