"use strict";

const { createHash, createHmac, randomUUID, timingSafeEqual } = require("node:crypto");

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_RETRIES = 2;
const DEFAULT_RETRY_BASE_MS = 200;
const DEFAULT_BATCH_CONCURRENCY = 5;

class VygEventError extends Error {
  /**
   * @param {string} message
   * @param {{
   *   code?: string,
   *   status?: number | null,
   *   attempts?: number,
   *   eventId?: string | null,
   *   body?: unknown,
   *   cause?: unknown
   * }} [options]
   */
  constructor(message, options = {}) {
    super(message);
    this.name = "VygEventError";
    this.code = options.code ?? "VYG_EVENT_ERROR";
    this.status = options.status ?? null;
    this.attempts = options.attempts ?? 0;
    this.eventId = options.eventId ?? null;
    this.body = options.body ?? null;
    if (options.cause !== undefined) {
      this.cause = options.cause;
    }
  }
}

/**
 * Convert UTF-8 string, Buffer, or Uint8Array to a Buffer, or null if unsupported.
 *
 * @param {unknown} rawBody
 * @returns {Buffer | null}
 */
function toUtf8Buffer(rawBody) {
  if (typeof rawBody === "string") {
    return Buffer.from(rawBody, "utf8");
  }
  if (Buffer.isBuffer(rawBody)) {
    return rawBody;
  }
  if (rawBody instanceof Uint8Array) {
    return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  }
  return null;
}

/**
 * Compute lowercase hex HMAC-SHA256 over the exact UTF-8 bytes of a payload.
 *
 * @param {string | Buffer | Uint8Array} rawBody
 * @param {string} secret
 * @returns {string}
 */
function signPayload(rawBody, secret) {
  if (typeof secret !== "string" || secret.length === 0) {
    throw new VygEventError("signing secret must be a non-empty string", {
      code: "INVALID_SECRET",
    });
  }
  const payload = toUtf8Buffer(rawBody);
  if (!payload) {
    throw new VygEventError("rawBody must be a UTF-8 string, Buffer, or Uint8Array", {
      code: "INVALID_RAW_BODY",
    });
  }
  return createHmac("sha256", secret).update(payload).digest("hex");
}

/**
 * Constant-time HMAC-SHA256 verification for VYG webhook signatures (`x-vyg-signature`).
 * Safely handles optional `sha256=` prefix and rejects malformed or mismatched signatures
 * without throwing.
 *
 * @param {{
 *   rawBody: string | Buffer | Uint8Array,
 *   signatureHeader: string | null | undefined,
 *   secret: string | null | undefined
 * }} input
 * @returns {boolean}
 */
function verifyWebhookSignature(input) {
  if (!input || typeof input !== "object") {
    return false;
  }
  const { rawBody, signatureHeader, secret } = input;
  if (typeof secret !== "string" || secret.length === 0) {
    return false;
  }
  if (typeof signatureHeader !== "string" || signatureHeader.trim().length === 0) {
    return false;
  }
  const payload = toUtf8Buffer(rawBody);
  if (!payload) {
    return false;
  }

  const normalizedHex = signatureHeader.trim().replace(/^sha256=/i, "");
  if (!/^[0-9a-f]{64}$/i.test(normalizedHex)) {
    return false;
  }

  const expectedDigest = createHmac("sha256", secret).update(payload).digest();
  const actualDigest = Buffer.from(normalizedHex, "hex");
  if (actualDigest.length !== expectedDigest.length) {
    return false;
  }
  return timingSafeEqual(actualDigest, expectedDigest);
}

/**
 * Build a deterministic, collision-resistant SHA-256 idempotency key from ordered parts.
 *
 * @param {ReadonlyArray<string | number | boolean | Date | null | undefined> | string | number} parts
 * @returns {string}
 */
function buildDeterministicEventKey(parts) {
  const list = Array.isArray(parts) ? parts : [parts];
  const normalized = [];
  for (const part of list) {
    if (part === null || part === undefined) {
      continue;
    }
    const str = part instanceof Date ? part.toISOString() : String(part).trim();
    if (str.length > 0) {
      normalized.push(str);
    }
  }
  if (normalized.length === 0) {
    throw new VygEventError("buildDeterministicEventKey requires at least one non-empty part", {
      code: "INVALID_KEY_PARTS",
    });
  }
  const canonical = normalized.join("\u001f");
  const digest = createHash("sha256").update(canonical, "utf8").digest("hex").slice(0, 32);
  return `evt_${digest}`;
}

/**
 * Build a deterministic, URL-safe Meta CAPI shared `event_id` for browser pixel
 * and server CAPI conversion deduplication.
 *
 * @param {string} prefix
 * @param {string | number | Date | ReadonlyArray<string | number | boolean | Date | null | undefined>} seed
 * @returns {string}
 */
function buildMetaCapiEventId(prefix, seed) {
  const cleanPrefix =
    String(prefix ?? "vyg")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "_")
      .replace(/^[_-]+|[_-]+$/g, "")
      .slice(0, 24) || "vyg";

  const seedList = Array.isArray(seed) ? seed : [seed];
  const normalizedSeed = [];
  for (const item of seedList) {
    if (item === null || item === undefined) {
      continue;
    }
    const str = item instanceof Date ? item.toISOString() : String(item).trim();
    if (str.length > 0) {
      normalizedSeed.push(str);
    }
  }
  if (normalizedSeed.length === 0) {
    throw new VygEventError("buildMetaCapiEventId requires a non-empty seed", {
      code: "INVALID_META_SEED",
    });
  }

  const canonical = `${cleanPrefix}\u001f${normalizedSeed.join("\u001f")}`;
  const digest = createHash("sha256").update(canonical, "utf8").digest("hex").slice(0, 24);
  return `${cleanPrefix}_${digest}`;
}

/**
 * Trim, lowercase, and validate an email address. Returns null when invalid.
 *
 * @param {unknown} email
 * @returns {string | null}
 */
function normalizeEmail(email) {
  if (typeof email !== "string") {
    return null;
  }
  const cleaned = email.trim().toLowerCase();
  if (cleaned.length === 0 || cleaned.length > 254 || /\s/.test(cleaned)) {
    return null;
  }
  const atIndex = cleaned.indexOf("@");
  if (atIndex <= 0 || atIndex !== cleaned.lastIndexOf("@")) {
    return null;
  }

  const local = cleaned.slice(0, atIndex);
  const domain = cleaned.slice(atIndex + 1);
  if (
    local.length === 0 ||
    local.length > 64 ||
    local.startsWith(".") ||
    local.endsWith(".") ||
    local.includes("..") ||
    !/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$/.test(local)
  ) {
    return null;
  }

  if (
    domain.length < 3 ||
    domain.length > 253 ||
    !domain.includes(".") ||
    domain.startsWith(".") ||
    domain.endsWith(".") ||
    domain.includes("..")
  ) {
    return null;
  }

  const labels = domain.split(".");
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      return null;
    }
  }
  const tld = labels[labels.length - 1];
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(tld)) {
    return null;
  }

  return cleaned;
}

/**
 * Normalize a phone number into clean E.164 format (`+<country><subscriber>`), or null if invalid.
 *
 * @param {unknown} phone
 * @param {string | number} [defaultCountryCode]
 * @returns {string | null}
 */
function normalizePhoneE164(phone, defaultCountryCode = "1") {
  if (typeof phone !== "string" && typeof phone !== "number") {
    return null;
  }
  const raw = String(phone).trim();
  if (raw.length === 0) {
    return null;
  }

  const compact = raw.replace(/[\s().-]+/g, "");
  if (!/^(?:\+|00)?\d+$/.test(compact)) {
    return null;
  }

  const cc = String(defaultCountryCode ?? "1").replace(/\D+/g, "") || "1";

  if (compact.startsWith("+")) {
    const digits = compact.slice(1);
    return /^[1-9]\d{6,14}$/.test(digits) ? `+${digits}` : null;
  }

  if (compact.startsWith("00")) {
    const digits = compact.slice(2);
    return /^[1-9]\d{6,14}$/.test(digits) ? `+${digits}` : null;
  }

  const digits = compact;
  if (cc === "1") {
    if (digits.length === 10 && !digits.startsWith("0")) {
      return `+1${digits}`;
    }
    if (digits.length === 11 && digits.startsWith("1") && digits[1] !== "0") {
      return `+${digits}`;
    }
    return null;
  }

  if (!digits.startsWith("0") && digits.startsWith(cc) && digits.length >= cc.length + 7 && digits.length <= 15) {
    return `+${digits}`;
  }

  const national = digits.startsWith("0") ? digits.slice(1) : digits;
  if (national.length === 0 || national.startsWith("0")) {
    return null;
  }
  const combined = `${cc}${national}`;
  return /^[1-9]\d{7,14}$/.test(combined) ? `+${combined}` : null;
}

/**
 * Normalize an optional timestamp input into an ISO-8601 string.
 *
 * @param {string | number | Date | undefined} value
 * @returns {string | null}
 */
function normalizeOccurredAt(value) {
  if (value === undefined || value === null) {
    return null;
  }
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new VygEventError("occurredAt Date is invalid", { code: "INVALID_OCCURRED_AT" });
    }
    return value.toISOString();
  }
  if (typeof value === "number") {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) {
      throw new VygEventError("occurredAt timestamp is invalid", { code: "INVALID_OCCURRED_AT" });
    }
    return date.toISOString();
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  throw new VygEventError("occurredAt must be a Date, timestamp number, or ISO string", {
    code: "INVALID_OCCURRED_AT",
  });
}

/**
 * Parse Retry-After header seconds when present.
 *
 * @param {Response | { headers?: { get?: (name: string) => string | null } }} response
 * @returns {number | null}
 */
function parseRetryAfterMs(response) {
  const header = response?.headers?.get?.("retry-after");
  if (!header) {
    return null;
  }
  const seconds = Number(header);
  if (Number.isFinite(seconds) && seconds > 0) {
    return seconds * 1000;
  }
  const parsedDate = Date.parse(header);
  if (Number.isFinite(parsedDate)) {
    const delta = parsedDate - Date.now();
    return delta > 0 ? delta : null;
  }
  return null;
}

/**
 * Sleep for `ms` milliseconds.
 *
 * @param {number} ms
 * @returns {Promise<void>}
 */
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Create a zero-dependency client for sending signed VYG Events in canonical
 * `{ type, event_id, data }` wire format with leading `data.event_key`.
 *
 * @param {{
 *   ingestUrl?: string | null,
 *   signingSecret?: string | null,
 *   brandId?: string | null,
 *   timeoutMs?: number,
 *   maxRetries?: number,
 *   retryBaseMs?: number,
 *   throwOnError?: boolean,
 *   fetchImpl?: typeof fetch
 * }} [config]
 */
function createVygClient(config = {}) {
  const ingestUrl = typeof config.ingestUrl === "string" ? config.ingestUrl.trim() : "";
  const signingSecret = typeof config.signingSecret === "string" ? config.signingSecret : "";
  const defaultBrandId = typeof config.brandId === "string" ? config.brandId.trim() : "";
  const timeoutMs = Number.isFinite(config.timeoutMs) && config.timeoutMs > 0 ? config.timeoutMs : DEFAULT_TIMEOUT_MS;
  const maxRetries =
    Number.isInteger(config.maxRetries) && config.maxRetries >= 0 ? config.maxRetries : DEFAULT_MAX_RETRIES;
  const retryBaseMs =
    Number.isFinite(config.retryBaseMs) && config.retryBaseMs >= 0 ? config.retryBaseMs : DEFAULT_RETRY_BASE_MS;
  const throwOnError = Boolean(config.throwOnError);
  const fetchImpl = config.fetchImpl ?? globalThis.fetch;

  /**
   * Build the canonical `{ type, event_id, data }` VYG event payload with
   * `event_key` always placed as the leading key inside `data`.
   *
   * @param {{
   *   type: string,
   *   eventId?: string,
   *   eventKey?: string,
   *   idempotencyParts?: ReadonlyArray<string | number | boolean | Date | null | undefined>,
   *   data?: Record<string, unknown>,
   *   occurredAt?: string | number | Date,
   *   brandId?: string
   * }} input
   */
  function buildEventBody(input) {
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      throw new VygEventError("Event input must be a plain object", { code: "INVALID_EVENT" });
    }
    const type = typeof input.type === "string" ? input.type.trim() : "";
    if (type.length === 0) {
      throw new VygEventError("Event type must be a non-empty string", { code: "INVALID_EVENT_TYPE" });
    }
    if (
      input.data !== undefined &&
      (typeof input.data !== "object" || input.data === null || Array.isArray(input.data))
    ) {
      throw new VygEventError("Event data must be a plain object", { code: "INVALID_EVENT_DATA" });
    }

    const rawData = input.data ?? {};
    const dataEventKey =
      typeof rawData.event_key === "string" && rawData.event_key.trim().length > 0
        ? rawData.event_key.trim()
        : "";
    const explicitEventKey =
      typeof input.eventKey === "string" && input.eventKey.trim().length > 0
        ? input.eventKey.trim()
        : "";
    const explicitEventId =
      typeof input.eventId === "string" && input.eventId.trim().length > 0
        ? input.eventId.trim()
        : "";

    let resolvedEventKey = explicitEventKey || dataEventKey;
    if (!resolvedEventKey && input.idempotencyParts !== undefined) {
      resolvedEventKey = buildDeterministicEventKey(input.idempotencyParts);
    }
    if (!resolvedEventKey && explicitEventId) {
      resolvedEventKey = explicitEventId;
    }
    if (!resolvedEventKey) {
      resolvedEventKey = `evt_${randomUUID().replace(/-/g, "")}`;
    }

    const resolvedEventId = explicitEventId || resolvedEventKey;
    const effectiveBrandId =
      (typeof input.brandId === "string" ? input.brandId.trim() : "") || defaultBrandId;
    const occurredAtIso = normalizeOccurredAt(input.occurredAt);

    /** @type {Record<string, unknown>} */
    const orderedData = {
      event_key: resolvedEventKey,
    };
    if (effectiveBrandId && !Object.prototype.hasOwnProperty.call(rawData, "brand_id")) {
      orderedData.brand_id = effectiveBrandId;
    }
    if (occurredAtIso && !Object.prototype.hasOwnProperty.call(rawData, "occurred_at")) {
      orderedData.occurred_at = occurredAtIso;
    }
    for (const [key, value] of Object.entries(rawData)) {
      if (key === "event_key") {
        continue;
      }
      orderedData[key] = value;
    }

    return {
      type,
      event_id: resolvedEventId,
      data: orderedData,
    };
  }

  /**
   * Sign a raw UTF-8 body using this client's configured signing secret (or an override secret).
   *
   * @param {string | Buffer | Uint8Array} rawBody
   * @param {string} [secretOverride]
   * @returns {string}
   */
  function clientSignPayload(rawBody, secretOverride) {
    return signPayload(rawBody, secretOverride ?? signingSecret);
  }

  /**
   * Internal delivery helper shared by `sendEvent` and `sendBatch`.
   *
   * @param {Parameters<typeof buildEventBody>[0]} input
   * @param {boolean} shouldThrow
   */
  async function deliverEvent(input, shouldThrow) {
    const body = buildEventBody(input);
    const eventId = body.event_id;
    const eventKey = String(body.data.event_key);

    if (!ingestUrl) {
      return {
        ok: false,
        skipped: true,
        reason: "ingest_url_unset",
        status: null,
        attempts: 0,
        eventId,
        eventKey,
        body: null,
      };
    }

    if (typeof fetchImpl !== "function") {
      const err = new VygEventError("No fetch implementation available in this runtime", {
        code: "MISSING_FETCH",
        eventId,
      });
      if (shouldThrow) {
        throw err;
      }
      return {
        ok: false,
        skipped: false,
        status: null,
        attempts: 0,
        eventId,
        eventKey,
        body: null,
        error: err.message,
      };
    }

    // Serialize once and sign the exact UTF-8 bytes sent over the wire.
    const rawBody = JSON.stringify(body);
    const effectiveBrandId =
      (typeof input.brandId === "string" ? input.brandId.trim() : "") || defaultBrandId;

    /** @type {Record<string, string>} */
    const headers = {
      "content-type": "application/json",
      "x-vyg-topic": body.type,
      "x-vyg-event-id": eventId,
    };
    if (signingSecret) {
      headers["x-vyg-signature"] = signPayload(rawBody, signingSecret);
    }
    if (effectiveBrandId) {
      headers["x-vyg-brand-id"] = effectiveBrandId;
    }

    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
      const attempts = attempt + 1;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);

      try {
        const response = await fetchImpl(ingestUrl, {
          method: "POST",
          headers,
          body: rawBody,
          signal: controller.signal,
        });
        clearTimeout(timer);

        const rawText = await response.text();
        let parsed = null;
        if (rawText) {
          try {
            parsed = JSON.parse(rawText);
          } catch {
            parsed = { raw: rawText };
          }
        }

        if (response.ok) {
          return {
            ok: true,
            skipped: false,
            status: response.status,
            attempts,
            eventId,
            eventKey,
            body: parsed,
          };
        }

        const retryable = response.status === 429 || response.status >= 500;
        if (retryable && attempt < maxRetries) {
          const delayMs = parseRetryAfterMs(response) ?? retryBaseMs * 2 ** attempt;
          await sleep(delayMs);
          continue;
        }

        const message = `VYG ingest request failed with HTTP ${response.status}`;
        if (shouldThrow) {
          throw new VygEventError(message, {
            code: "HTTP_ERROR",
            status: response.status,
            attempts,
            eventId,
            body: parsed,
          });
        }
        return {
          ok: false,
          skipped: false,
          status: response.status,
          attempts,
          eventId,
          eventKey,
          body: parsed,
          error: message,
        };
      } catch (err) {
        clearTimeout(timer);
        if (err instanceof VygEventError) {
          throw err;
        }

        const isAbort =
          controller.signal.aborted ||
          (err && typeof err === "object" && "name" in err && err.name === "AbortError");

        if (attempt < maxRetries) {
          await sleep(retryBaseMs * 2 ** attempt);
          continue;
        }

        const code = isAbort ? "TIMEOUT" : "NETWORK_ERROR";
        const message = isAbort
          ? `VYG ingest request timed out after ${timeoutMs}ms`
          : err instanceof Error
            ? err.message
            : "VYG ingest network error";

        if (shouldThrow) {
          throw new VygEventError(message, {
            code,
            status: null,
            attempts,
            eventId,
            body: null,
            cause: err,
          });
        }

        return {
          ok: false,
          skipped: false,
          status: null,
          attempts,
          eventId,
          eventKey,
          body: null,
          error: message,
        };
      }
    }

    return {
      ok: false,
      skipped: false,
      status: null,
      attempts: maxRetries + 1,
      eventId,
      eventKey,
      body: null,
      error: "VYG ingest request exhausted retries",
    };
  }

  /**
   * Send a single canonical VYG event.
   *
   * @param {Parameters<typeof buildEventBody>[0]} input
   */
  async function sendEvent(input) {
    return deliverEvent(input, throwOnError);
  }

  /**
   * Send multiple VYG events with bounded concurrency and return a structured
   * summary preserving input order even under partial failures.
   *
   * @param {Array<Parameters<typeof buildEventBody>[0]>} events
   * @param {{ concurrency?: number }} [options]
   */
  async function sendBatch(events, options = {}) {
    if (!Array.isArray(events)) {
      throw new VygEventError("events must be an array", { code: "INVALID_EVENTS_ARRAY" });
    }
    if (events.length === 0) {
      return {
        ok: true,
        total: 0,
        succeeded: 0,
        failed: 0,
        skipped: 0,
        results: [],
      };
    }

    const rawConcurrency = options.concurrency ?? DEFAULT_BATCH_CONCURRENCY;
    const concurrency = Number.isFinite(rawConcurrency) && rawConcurrency >= 1
      ? Math.floor(rawConcurrency)
      : DEFAULT_BATCH_CONCURRENCY;

    /** @type {Array<Awaited<ReturnType<typeof deliverEvent>>>} */
    const results = new Array(events.length);
    let nextIndex = 0;

    async function worker() {
      while (true) {
        const index = nextIndex;
        nextIndex += 1;
        if (index >= events.length) {
          return;
        }
        try {
          results[index] = await deliverEvent(events[index], false);
        } catch (err) {
          results[index] = {
            ok: false,
            skipped: false,
            status: null,
            attempts: 0,
            eventId: "",
            eventKey: "",
            body: null,
            error: err instanceof Error ? err.message : String(err),
          };
        }
      }
    }

    const workerCount = Math.min(concurrency, events.length);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));

    let succeeded = 0;
    let failed = 0;
    let skipped = 0;
    for (const res of results) {
      if (res.ok) {
        succeeded += 1;
      } else if (res.skipped) {
        skipped += 1;
      } else {
        failed += 1;
      }
    }

    return {
      ok: failed === 0 && skipped === 0,
      total: events.length,
      succeeded,
      failed,
      skipped,
      results,
    };
  }

  return {
    sendEvent,
    sendBatch,
    signPayload: clientSignPayload,
    buildEventBody,
  };
}

module.exports = {
  VygEventError,
  buildDeterministicEventKey,
  buildMetaCapiEventId,
  createVygClient,
  normalizeEmail,
  normalizePhoneE164,
  signPayload,
  verifyWebhookSignature,
};
