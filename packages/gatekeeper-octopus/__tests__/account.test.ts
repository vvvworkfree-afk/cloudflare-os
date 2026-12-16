// Drives the real OctopusAccount.receive() against an in-memory storage. The Workers runtime is
// replaced by minimal stand-ins, so this runs under plain Node: what it pins is the alarm the
// receiver must set after queueing a delivery, which the HookRegistry contract requires.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("cloudflare:workers", () => ({
  DurableObject: class {
    ctx: unknown;
    env: unknown;
    constructor(ctx: unknown, env: unknown) {
      this.ctx = ctx;
      this.env = env;
    }
  },
  RpcTarget: class {},
  RpcStub: class {},
  WorkerEntrypoint: class {},
  restore: Symbol("restore"),
}));
vi.mock("capnweb-validate", () => ({
  validateRpc: () => (target: unknown) => target,
  skipRpcValidation: () => (target: unknown) => target,
}));
vi.mock("@gadgets/observability/logger", () => ({
  createLogger: () => ({ warn() {}, info() {}, error() {}, debug() {} }),
}));

const { OctopusAccount } = await import("../src/index");

const SECRET = "s".repeat(40);
const NOW = Date.UTC(2026, 11, 17, 12, 0, 0);

/** An in-memory stand-in for the Durable Object's sync KV, with the list options the kit uses. */
function fakeStorage() {
  const data = new Map<string, unknown>();
  const alarms: number[] = [];
  const kv = {
    get: <T>(key: string) => data.get(key) as T | undefined,
    put: (key: string, value: unknown) => void data.set(key, value),
    delete: (key: string) => data.delete(key),
    *list<T>({ prefix = "", end, limit }: { prefix?: string; end?: string; limit?: number } = {}) {
      let n = 0;
      for (const key of [...data.keys()].toSorted()) {
        if (!key.startsWith(prefix)) continue;
        if (end !== undefined && key > end) continue;
        if (limit !== undefined && n++ >= limit) return;
        yield [key, data.get(key) as T] as [string, T];
      }
    },
  };
  return {
    kv,
    alarms,
    transactionSync: <T>(fn: () => T): T => fn(),
    setAlarm: vi.fn(async (time: number) => void alarms.push(time)),
    deleteAlarm: vi.fn(async () => void alarms.splice(0)),
    deleteAll: vi.fn(async () => data.clear()),
  };
}

async function signed(deliveryId: string, artifactId: string) {
  const payload = `# ${artifactId}\n\nBody.\n`;
  const body = new TextEncoder().encode(JSON.stringify({
    schema: "octopus.artifact.delivery.v1",
    delivery_id: deliveryId,
    source: { interface: "i", run: "r", checkpoint: "c", epoch: 1 },
    verified_by: { mark: "m" },
    artifact: {
      id: artifactId,
      content_hash: "0".repeat(64),
      size_bytes: payload.length,
      payload_base64: btoa(payload),
    },
  }));
  const timestamp = String(Math.floor(NOW / 1000));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(SECRET),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, mix(timestamp, body)));
  const signature = "v1=" + [...mac].map((b) => b.toString(16).padStart(2, "0")).join("");
  return {
    body,
    headers: { timestamp, signature, idempotencyKey: deliveryId },
  };
}

/** `${timestamp}.` followed by the body bytes, the input Octopus OS signs. */
function mix(timestamp: string, body: Uint8Array): Uint8Array {
  const prefix = new TextEncoder().encode(`${timestamp}.`);
  const out = new Uint8Array(prefix.length + body.length);
  out.set(prefix);
  out.set(body, prefix.length);
  return out;
}

describe("OctopusAccount.receive", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(NOW);
  });
  afterEach(() => vi.useRealTimers());

  function account() {
    const storage = fakeStorage();
    const ctx = { storage, id: { toString: () => "acct" }, exports: {} };
    const instance = new OctopusAccount(ctx as never, {} as never);
    storage.kv.put("secret", SECRET);
    return { instance, storage };
  }

  it("brings the alarm forward to now when a delivery is accepted", async () => {
    const { instance, storage } = account();
    const { body, headers } = await signed("ab".repeat(32), "weekly");

    const result = await instance.receive(headers, body);

    expect(result).toEqual({ status: 202, message: "accepted" });
    expect(storage.setAlarm).toHaveBeenCalledWith(NOW);
  });

  it("does not touch the alarm for a duplicate delivery", async () => {
    const { instance, storage } = account();
    const { body, headers } = await signed("cd".repeat(32), "weekly");
    await instance.receive(headers, body);
    storage.setAlarm.mockClear();

    const again = await instance.receive(headers, body);

    expect(again.status).toBe(200);
    expect(storage.setAlarm).not.toHaveBeenCalled();
  });

  it("does not touch the alarm for a refused delivery", async () => {
    const { instance, storage } = account();
    const { body, headers } = await signed("ef".repeat(32), "weekly");

    const refused = await instance.receive({ ...headers, signature: "v1=" + "0".repeat(64) }, body);

    expect(refused.status).toBe(401);
    expect(storage.setAlarm).not.toHaveBeenCalled();
  });
});
