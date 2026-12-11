"use strict";

const assert = require("node:assert/strict");
const cjs = require("../index.cjs");

async function main() {
  const esm = await import("../index.mjs");

  const expectedExports = [
    "VygEventError",
    "buildDeterministicEventKey",
    "buildMetaCapiEventId",
    "createVygClient",
    "normalizeEmail",
    "normalizePhoneE164",
    "signPayload",
    "verifyWebhookSignature",
  ];

  assert.deepEqual(Object.keys(cjs).sort(), expectedExports);
  assert.deepEqual(Object.keys(esm).sort(), expectedExports);

  const secret = "cjs-smoke-secret";
  const client = cjs.createVygClient({
    ingestUrl: "https://hook.vyg.app/custom/wh_cjs",
    signingSecret: secret,
    brandId: "brand_cjs",
    fetchImpl: async (_url, init) => {
      assert.equal(
        cjs.verifyWebhookSignature({
          rawBody: init.body,
          signatureHeader: init.headers["x-vyg-signature"],
          secret,
        }),
        true
      );
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        text: async () => JSON.stringify({ ok: true }),
      };
    },
  });

  assert.deepEqual(
    Object.keys(client).sort(),
    ["buildEventBody", "sendBatch", "sendEvent", "signPayload"]
  );

  const eventKey = cjs.buildDeterministicEventKey(["order_completed", "ord_cjs_1"]);
  assert.equal(eventKey, esm.buildDeterministicEventKey(["order_completed", "ord_cjs_1"]));

  const metaId = cjs.buildMetaCapiEventId("purchase", "ord_cjs_1");
  assert.equal(metaId, esm.buildMetaCapiEventId("purchase", "ord_cjs_1"));

  assert.equal(cjs.normalizeEmail("  Smoke@Example.COM "), "smoke@example.com");
  assert.equal(cjs.normalizePhoneE164("(415) 555-0199"), "+14155550199");

  const res = await client.sendEvent({
    type: "order_completed",
    eventKey,
    data: { email: cjs.normalizeEmail("Smoke@Example.COM") },
  });
  assert.equal(res.ok, true);
  assert.equal(res.status, 200);
  assert.equal(res.eventKey, eventKey);

  console.log("cjs-smoke: PASS (" + expectedExports.join(",") + ")");
}

main().catch((err) => {
  console.error("cjs-smoke: FAIL", err);
  process.exit(1);
});
