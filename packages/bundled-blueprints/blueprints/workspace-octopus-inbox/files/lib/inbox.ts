// The approval inbox's pure rules: what a delivery must look like before it is stored, and what
// the panel and the document get from it. A delivery's metadata lives under `inbox:<id>` and its
// text under `text:<id>`, so listing the panel never reads the texts.

import type { InboxDelivery, InboxItem } from "./protocol.ts";

/** The most UTF-8 bytes of text one delivery may carry. */
export const MAX_DELIVERY_BYTES = 512 * 1024;
/** The most deliveries kept undecided at once; one past it is refused until a decision frees a place. */
export const MAX_PENDING = 200;
/** How many characters of a delivery the panel shows before it is approved. */
export const PREVIEW_CHARS = 1200;
/** The longest name a person's decision may carry. */
export const MAX_DECIDER_CHARS = 200;

export const META_PREFIX = "inbox:";
export const TEXT_PREFIX = "text:";
export const PENDING_COUNT_KEY = "inbox-pending-count";

const ID = /^[0-9a-f]{64}$/;
const ARTIFACT_ID = /^[^\u0000-\u001f\u007f/\\]{1,256}$/;

/** A delivery's metadata as stored: what the panel lists. */
export type StoredItem = InboxItem;

/**
 * `value` as a delivery, or a TypeError naming what is wrong with it. The gatekeeper checks the
 * same things first; the Gadget checks again, since the hook's sender is not trusted with them.
 */
export function parseDelivery(value: unknown): InboxDelivery {
  const record = value as Partial<Record<keyof InboxDelivery, unknown>> | null;
  if (typeof record !== "object" || record === null) throw new TypeError("A delivery must be an object.");
  const { id, artifactId, text, receivedAt } = record;
  if (typeof id !== "string" || !ID.test(id)) throw new TypeError("A delivery needs a 64-character hex id.");
  if (typeof artifactId !== "string" || !ARTIFACT_ID.test(artifactId)) throw new TypeError("A delivery needs an artifact name.");
  if (typeof text !== "string") throw new TypeError("A delivery needs its text.");
  if (new TextEncoder().encode(text).length > MAX_DELIVERY_BYTES) {
    throw new TypeError(`A delivery's text may not exceed ${MAX_DELIVERY_BYTES} bytes.`);
  }
  if (text.includes("\u0000")) throw new TypeError("A delivery's text may not contain NUL.");
  if (typeof receivedAt !== "number" || !Number.isFinite(receivedAt)) throw new TypeError("A delivery needs its receipt time.");
  return { id, artifactId, text, receivedAt };
}

/** The metadata a newly accepted delivery is stored with: pending, and nothing decided. */
export function pendingItem(delivery: InboxDelivery): StoredItem {
  return {
    id: delivery.id,
    artifactId: delivery.artifactId,
    status: "pending",
    receivedAt: delivery.receivedAt,
    preview: delivery.text.slice(0, PREVIEW_CHARS),
    bytes: new TextEncoder().encode(delivery.text).length,
  };
}

/** The Markdown an approved delivery adds to the document, with where it came from beneath it. */
export function approvedMarkdown(item: StoredItem, text: string, decidedBy: string, decidedAt: number): string {
  return `## ${item.artifactId}\n\n${text.trimEnd()}\n\n` +
    `_Approved from Octopus OS delivery \`${item.id.slice(0, 12)}\` by ${decidedBy} at ${new Date(decidedAt).toISOString()}._`;
}

/** The name a decision is recorded under, from the editor that sent it. */
export function deciderName(by: unknown): string {
  if (typeof by !== "string" || by.length === 0 || by.length > MAX_DECIDER_CHARS) {
    throw new TypeError(`A decision names its editor in 1 to ${MAX_DECIDER_CHARS} characters.`);
  }
  return `editor ${by}`;
}
