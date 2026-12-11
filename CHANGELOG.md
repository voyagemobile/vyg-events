# Changelog

All notable changes to `@vyg/events` are documented in this file.

## [1.0.0] - 2026-12-11

### Added

- Initial zero-dependency dual ESM (`index.mjs`) and CommonJS (`index.cjs`) release with complete TypeScript definitions (`index.d.ts`).
- `createVygClient` for canonical `{ type, event_id, data }` VYG Events ingestion with leading `data.event_key`, exact UTF-8 byte HMAC-SHA256 signing (`x-vyg-signature`), `x-vyg-topic`, `x-vyg-event-id`, optional `x-vyg-brand-id`, exponential retry backoff on HTTP `429` and `5xx`, abort timeout enforcement, silent best-effort default with optional `throwOnError: true`, and safe no-op when `ingestUrl` is unset.
- `sendBatch` with bounded concurrency and ordered partial failure summaries.
- `signPayload` and constant-time `verifyWebhookSignature` (supporting optional `sha256=` prefix and safe rejection of malformed or mismatched headers).
- `buildDeterministicEventKey` and `buildMetaCapiEventId` for idempotent retries and browser-to-server Meta CAPI deduplication.
- `normalizeEmail` and `normalizePhoneE164` helpers for clean identity matching.
- GitHub Actions CI (`Node 18, 20, 22`) and npm Trusted Publishing (`--provenance --access public`) workflows.
