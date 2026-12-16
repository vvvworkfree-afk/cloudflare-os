import { describe, expect, it } from "vitest";
import { DeliveryError, MAX_PAYLOAD_BYTES, parseDelivery, verifySignature } from "../src/delivery";

// Signed by Octopus OS's own Python `_sign` (cloudflare_os_life.py), so this pins the wire format.
const vector = {
  "secret": "ssssssssssssssssssssssssssssssssssssssss",
  "ts": "1700000000",
  "body": "{\"artifact\":{\"content_hash\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"id\":\"weekly-report\",\"payload_base64\":\"IyBIZWxsbwoKQm9keSB0ZXh0\",\"size_bytes\":18},\"delivery_id\":\"810542b14117e6451c11f5cbf992dd934f23c1ef48d059d2ebc65566b00e0c20\",\"schema\":\"octopus.artifact.delivery.v1\",\"source\":{\"checkpoint\":\"c\",\"epoch\":1,\"interface\":\"i\",\"run\":\"r\"},\"verified_by\":{\"mark\":\"m\"}}",
  "sig": "v1=cd9b0954203e64bebd589d1ec1a3064f6b19b338c20f7af25a57eaabf2d20b29",
  "id": "810542b14117e6451c11f5cbf992dd934f23c1ef48d059d2ebc65566b00e0c20",
  "payload": "# Hello\n\nBody text"
} as {
  secret: string; ts: string; body: string; sig: string; id: string; payload: string;
};
const body = new TextEncoder().encode(vector.body);
const now = Number(vector.ts) * 1000;

describe("verifySignature", () => {
  it("accepts the signature Octopus OS's Python sender produces", async () => {
    await expect(verifySignature(vector.secret, vector.ts, vector.sig, body, now)).resolves.toBeUndefined();
  });

  it("refuses a body that was changed after signing", async () => {
    const tampered = new TextEncoder().encode(vector.body.replace("weekly-report", "weekly-reporT"));
    await expect(verifySignature(vector.secret, vector.ts, vector.sig, tampered, now))
      .rejects.toMatchObject({ status: 401 });
  });

  it("refuses a wrong secret", async () => {
    await expect(verifySignature("x".repeat(40), vector.ts, vector.sig, body, now))
      .rejects.toBeInstanceOf(DeliveryError);
  });

  it("refuses a timestamp outside the clock skew", async () => {
    await expect(verifySignature(vector.secret, vector.ts, vector.sig, body, now + 6 * 60 * 1000))
      .rejects.toMatchObject({ status: 401 });
  });

  it("refuses a missing or malformed signature", async () => {
    await expect(verifySignature(vector.secret, vector.ts, null, body, now)).rejects.toMatchObject({ status: 401 });
    await expect(verifySignature(vector.secret, vector.ts, vector.sig.slice(3), body, now))
      .rejects.toMatchObject({ status: 401 });
    await expect(verifySignature(vector.secret, null, vector.sig, body, now)).rejects.toMatchObject({ status: 401 });
  });
});

describe("parseDelivery", () => {
  it("returns the id, artifact name and text of a valid envelope", () => {
    expect(parseDelivery(body, vector.id)).toEqual({ id: vector.id, artifactId: "weekly-report", text: vector.payload });
  });

  it("refuses an Idempotency-Key that does not match delivery_id", () => {
    expect(() => parseDelivery(body, "f".repeat(64))).toThrow(DeliveryError);
    expect(() => parseDelivery(body, null)).toThrow(DeliveryError);
  });

  it("refuses an envelope with the wrong schema", () => {
    const other = new TextEncoder().encode(vector.body.replace("octopus.artifact.delivery.v1", "octopus.other.v1"));
    expect(() => parseDelivery(other, vector.id)).toThrow(/schema/);
  });

  it("refuses a size_bytes that does not match the payload", () => {
    const wrong = new TextEncoder().encode(vector.body.replace('"size_bytes":18', '"size_bytes":19'));
    expect(() => parseDelivery(wrong, vector.id)).toThrow(/size_bytes/);
  });

  it("refuses a payload over the size cap with 413", () => {
    const big = { length: MAX_PAYLOAD_BYTES + 1 };
    const payload = btoa("a".repeat(MAX_PAYLOAD_BYTES + 1));
    const env = JSON.stringify({
      schema: "octopus.artifact.delivery.v1", delivery_id: vector.id,
      artifact: { id: "big", payload_base64: payload, size_bytes: big.length },
    });
    try {
      parseDelivery(new TextEncoder().encode(env), vector.id);
      throw new Error("expected a refusal");
    } catch (error) {
      expect(error).toMatchObject({ status: 413 });
    }
  });

  it("refuses a payload that is not UTF-8 text with 415", () => {
    const binary = btoa(String.fromCharCode(0xff, 0xfe, 0x00));
    const env = JSON.stringify({
      schema: "octopus.artifact.delivery.v1", delivery_id: vector.id,
      artifact: { id: "bin", payload_base64: binary, size_bytes: 3 },
    });
    try {
      parseDelivery(new TextEncoder().encode(env), vector.id);
      throw new Error("expected a refusal");
    } catch (error) {
      expect(error).toMatchObject({ status: 415 });
    }
  });
});
