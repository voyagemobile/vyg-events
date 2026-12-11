export type RawPayload = string | Buffer | Uint8Array;
export type KeyPart = string | number | boolean | Date | null | undefined;

export interface VygEventErrorOptions {
  code?: string;
  status?: number | null;
  attempts?: number;
  eventId?: string | null;
  body?: unknown;
  cause?: unknown;
}

export declare class VygEventError extends Error {
  code: string;
  status: number | null;
  attempts: number;
  eventId: string | null;
  body: unknown;
  cause?: unknown;
  constructor(message: string, options?: VygEventErrorOptions);
}

export interface VygClientConfig {
  ingestUrl?: string | null;
  signingSecret?: string | null;
  brandId?: string | null;
  timeoutMs?: number;
  maxRetries?: number;
  retryBaseMs?: number;
  throwOnError?: boolean;
  fetchImpl?: typeof fetch;
}

export interface VygEventInput {
  type: string;
  eventId?: string;
  eventKey?: string;
  idempotencyParts?: ReadonlyArray<KeyPart>;
  data?: Record<string, unknown>;
  occurredAt?: string | number | Date;
  brandId?: string;
}

export interface VygEventBody {
  type: string;
  event_id: string;
  data: {
    event_key: string;
    [key: string]: unknown;
  };
}

export interface VygSendEventResult {
  ok: boolean;
  skipped: boolean;
  status: number | null;
  attempts: number;
  eventId: string;
  eventKey: string;
  body: unknown;
  error?: string;
  reason?: string;
}

export interface VygSendBatchOptions {
  concurrency?: number;
}

export interface VygSendBatchResult {
  ok: boolean;
  total: number;
  succeeded: number;
  failed: number;
  skipped: number;
  results: VygSendEventResult[];
}

export interface VygClient {
  sendEvent(input: VygEventInput): Promise<VygSendEventResult>;
  sendBatch(events: VygEventInput[], options?: VygSendBatchOptions): Promise<VygSendBatchResult>;
  signPayload(rawBody: RawPayload, secretOverride?: string): string;
  buildEventBody(input: VygEventInput): VygEventBody;
}

export interface VerifyWebhookSignatureInput {
  rawBody: RawPayload;
  signatureHeader: string | null | undefined;
  secret: string | null | undefined;
}

export declare function createVygClient(config?: VygClientConfig): VygClient;
export declare function signPayload(rawBody: RawPayload, secret: string): string;
export declare function verifyWebhookSignature(input: VerifyWebhookSignatureInput): boolean;
export declare function buildDeterministicEventKey(parts: ReadonlyArray<KeyPart> | string | number): string;
export declare function buildMetaCapiEventId(prefix: string, seed: KeyPart | ReadonlyArray<KeyPart>): string;
export declare function normalizeEmail(email: unknown): string | null;
export declare function normalizePhoneE164(phone: unknown, defaultCountryCode?: string | number): string | null;
