// @vitest-environment node
import { describe, expect, it } from "vitest";
import {
  MAX_DELIVERY_BYTES, PREVIEW_CHARS, approvedMarkdown, deciderName, parseDelivery, pendingItem,
} from "../files/lib/inbox.ts";

const ID = "a".repeat(64);
const valid = { id: ID, artifactId: "weekly-report", text: "# Hello\n\nBody", receivedAt: 1_700_000_000_000 };

describe("parseDelivery", () => {
  it("accepts a well-formed delivery", () => {
    expect(parseDelivery(valid)).toEqual(valid);
  });

  it("refuses a delivery that is not an object", () => {
    expect(() => parseDelivery(null)).toThrow(/must be an object/);
    expect(() => parseDelivery("text")).toThrow(/must be an object/);
  });

  it("requires a 64-character lowercase hex id", () => {
    expect(() => parseDelivery({ ...valid, id: "A".repeat(64) })).toThrow(/64-character hex id/);
    expect(() => parseDelivery({ ...valid, id: "a".repeat(63) })).toThrow(/64-character hex id/);
    expect(() => parseDelivery({ ...valid, id: undefined })).toThrow(/64-character hex id/);
  });

  it("refuses artifact names with control characters, slashes or that are empty", () => {
    expect(() => parseDelivery({ ...valid, artifactId: "" })).toThrow(/artifact name/);
    expect(() => parseDelivery({ ...valid, artifactId: "a/b" })).toThrow(/artifact name/);
    expect(() => parseDelivery({ ...valid, artifactId: "a\nb" })).toThrow(/artifact name/);
  });

  it("caps the text at MAX_DELIVERY_BYTES of UTF-8, not of characters", () => {
    const atLimit = "a".repeat(MAX_DELIVERY_BYTES);
    expect(parseDelivery({ ...valid, text: atLimit }).text.length).toBe(MAX_DELIVERY_BYTES);
    // 'é' is two bytes, so this is over the limit with fewer characters than it.
    const over = "é".repeat(MAX_DELIVERY_BYTES / 2 + 1);
    expect(() => parseDelivery({ ...valid, text: over })).toThrow(/may not exceed/);
  });

  it("refuses NUL characters in the text", () => {
    expect(() => parseDelivery({ ...valid, text: "a\u0000b" })).toThrow(/NUL/);
  });

  it("needs a finite receipt time", () => {
    expect(() => parseDelivery({ ...valid, receivedAt: Number.NaN })).toThrow(/receipt time/);
    expect(() => parseDelivery({ ...valid, receivedAt: "now" })).toThrow(/receipt time/);
  });
});

describe("pendingItem", () => {
  it("stores a delivery as pending with a preview and its byte size", () => {
    const text = "é".repeat(PREVIEW_CHARS + 10);
    const item = pendingItem({ ...valid, text });
    expect(item).toEqual({
      id: ID,
      artifactId: "weekly-report",
      status: "pending",
      receivedAt: valid.receivedAt,
      preview: "é".repeat(PREVIEW_CHARS),
      bytes: new TextEncoder().encode(text).length,
    });
    expect(item).not.toHaveProperty("decidedBy");
  });
});

describe("approvedMarkdown", () => {
  it("appends the artifact as a section, with the approver and time beneath it", () => {
    const decidedAt = Date.UTC(2026, 11, 17, 9, 30);
    const item = pendingItem(valid);
    expect(approvedMarkdown(item, "Body  \n\n", "editor ed-1", decidedAt)).toBe(
      "## weekly-report\n\nBody\n\n_Approved from Octopus OS delivery `aaaaaaaaaaaa` by editor ed-1 at 2026-12-17T09:30:00.000Z._",
    );
  });
});

describe("deciderName", () => {
  it("records the editor that made the decision", () => {
    expect(deciderName("client-1")).toBe("editor client-1");
  });

  it("refuses an empty or overlong editor name", () => {
    expect(() => deciderName("")).toThrow(/names its editor/);
    expect(() => deciderName("x".repeat(201))).toThrow(/names its editor/);
    expect(() => deciderName(undefined)).toThrow(/names its editor/);
  });
});
