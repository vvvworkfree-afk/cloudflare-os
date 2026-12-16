// What a push from Octopus OS must look like before it is stored: its HMAC signature, its
// timestamp, and its envelope. Pure, so the Worker's request handling and the tests share it.
//
// The sender signs `${timestamp}.${body}` with the account's shared secret, HMAC-SHA256, and sends
// the result hex-encoded as `v1=<hex>` in X-Octopus-Signature. The Idempotency-Key header names the
// delivery, and the envelope repeats that id as `delivery_id`.

/** The envelope schema this gatekeeper accepts. */
export const SCHEMA = "octopus.artifact.delivery.v1";
/** The signature scheme prefix. */
export const SIGNATURE_VERSION = "v1";
/** The most decoded payload bytes one delivery may carry. */
export const MAX_PAYLOAD_BYTES = 512 * 1024;
/** The most request body bytes read; the base64 payload and envelope fit under this. */
export const MAX_BODY_BYTES = 1024 * 1024;
/** How far a signed timestamp may sit from the clock, in milliseconds. */
export const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;

const HEX_64 = /^[0-9a-f]{64}$/;
const ARTIFACT_ID = /^[^\p{Cc}/\\]{1,256}$/u;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** A refused delivery: the HTTP status to answer with and why. */
export class DeliveryError extends Error {
  constructor(readonly status: 400 | 401 | 413 | 415, message: string) {
    super(message);
    this.name = "DeliveryError";
  }
}

/** A delivery the gatekeeper accepts: what the Gadget's panel lists and approves. */
export type Delivery = {
  /** The delivery's id: the sender's Idempotency-Key, a 64-character hex digest. */
  id: string;
  /** The artifact's name in Octopus OS. */
  artifactId: string;
  /** The payload, decoded as UTF-8 text. */
  text: string;
};

const encoder = new TextEncoder();

/** Hex HMAC-SHA256 of `message` under `secret`. */
async function hmacHex(secret: string, message: Uint8Array): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, message));
  return Array.from(mac, byte => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * Whether `signature` is the `v1=` HMAC of `${timestamp}.${body}` under `secret`, and `timestamp`
 * is within MAX_CLOCK_SKEW_MS of `now`. The comparison is over fixed-length digests, so it is not
 * timing-sensitive in the signature's content.
 * @throws {DeliveryError} 401 when the timestamp or signature is missing or wrong.
 */
export async function verifySignature(
  secret: string, timestamp: string | null, signature: string | null, body: Uint8Array, now: number,
): Promise<void> {
  if (timestamp === null || !/^\d{1,13}$/.test(timestamp)) throw new DeliveryError(401, "A delivery needs its timestamp.");
  if (Math.abs(now - Number(timestamp) * 1000) > MAX_CLOCK_SKEW_MS) {
    throw new DeliveryError(401, "The delivery's timestamp is outside the accepted clock skew.");
  }
  if (signature === null || !signature.startsWith(`${SIGNATURE_VERSION}=`)) {
    throw new DeliveryError(401, "A delivery needs its signature.");
  }
  const prefix = encoder.encode(`${timestamp}.`);
  const message = new Uint8Array(prefix.length + body.length);
  message.set(prefix);
  message.set(body, prefix.length);
  const expected = await hmacHex(secret, message);
  const given = signature.slice(SIGNATURE_VERSION.length + 1);
  if (!constantTimeEqual(expected, given)) throw new DeliveryError(401, "The delivery's signature does not match.");
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * The delivery a signed body carries, after its schema, id, artifact name, size and kind are
 * checked. `idempotencyKey` must equal the envelope's `delivery_id`.
 * @throws {DeliveryError} 400 for a malformed envelope, 413 for a payload over the size cap, and
 * 415 for a payload that is not UTF-8 text.
 */
export function parseDelivery(body: Uint8Array, idempotencyKey: string | null): Delivery {
  let envelope: unknown;
  try {
    envelope = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(body));
  } catch {
    throw new DeliveryError(400, "A delivery must be UTF-8 JSON.");
  }
  const record = envelope as Record<string, unknown> | null;
  if (typeof record !== "object" || record === null || record.schema !== SCHEMA) {
    throw new DeliveryError(400, `A delivery must use the ${SCHEMA} schema.`);
  }
  const id = record.delivery_id;
  if (typeof id !== "string" || !HEX_64.test(id)) throw new DeliveryError(400, "A delivery needs a 64-character hex id.");
  if (idempotencyKey !== id) throw new DeliveryError(400, "Idempotency-Key must equal the delivery_id.");

  const artifact = record.artifact as Record<string, unknown> | null;
  if (typeof artifact !== "object" || artifact === null) throw new DeliveryError(400, "A delivery needs its artifact.");
  const { id: artifactId, size_bytes: sizeBytes, payload_base64: payload } = artifact;
  if (typeof artifactId !== "string" || !ARTIFACT_ID.test(artifactId)) {
    throw new DeliveryError(400, "A delivery needs an artifact name.");
  }
  if (typeof payload !== "string" || !BASE64.test(payload)) throw new DeliveryError(400, "A delivery needs its payload as base64.");
  // Decoded size, from the base64 length, before any decoding allocates it.
  const decodedMax = Math.floor(payload.length / 4) * 3;
  if (decodedMax > MAX_PAYLOAD_BYTES * 2) throw new DeliveryError(413, "A delivery's payload exceeds its size cap.");
  const bytes = Uint8Array.from(atob(payload), char => char.charCodeAt(0));
  if (bytes.length > MAX_PAYLOAD_BYTES) throw new DeliveryError(413, "A delivery's payload exceeds its size cap.");
  if (sizeBytes !== bytes.length) throw new DeliveryError(400, "A delivery's size_bytes does not match its payload.");

  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes);
  } catch {
    throw new DeliveryError(415, "A delivery's payload must be UTF-8 text.");
  }
  if (text.includes("\u0000")) throw new DeliveryError(415, "A delivery's payload must be text, not binary.");
  return { id, artifactId, text };
}
