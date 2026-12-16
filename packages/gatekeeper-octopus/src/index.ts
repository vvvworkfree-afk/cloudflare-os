// The Octopus OS gatekeeper: receives artifacts that Octopus OS pushes over HTTP, signed with a
// shared secret, and holds each one pending until a Gadget's approval panel decides it.
//
// A connection is one Octopus OS interface's account. Connecting asks for its shared secret in a
// form (this module's `/connect` route), then the account is live. Its signed `/webhook` route
// verifies each push, dedupes it by Idempotency-Key, and queues it for every enabled hook. A hook
// is a Gadget's `inboxReceiver()`, bound through the Connections page; delivery goes through the
// kit's `HookRegistry`, which retries a failed delivery from the account's alarm.
//
// Nothing here acts on a delivery: the Gadget stores it as pending and a person approves it.

import { DurableObject, RpcStub, RpcTarget, WorkerEntrypoint, restore } from "cloudflare:workers";
import { skipRpcValidation, validateRpc } from "capnweb-validate";
import { createLogger } from "@gadgets/observability/logger";
import { readBytesCapped } from "@gadgets/gatekeeper-kit/response-body";
import { HookRegistry, type HookDelivery } from "@gadgets/gatekeeper-kit/hook-registry";
import {
  connectFormHtml, connectHandoffPageHtml, CONNECT_FORM_NONCE_FIELD, formPageResponse,
  htmlResponse, INVALID_LINK_HTML, readConnectForm,
} from "@gadgets/gatekeeper-kit/connect-pages";
import {
  advanceToOAuth, claimOAuth, putInitiation, type StoredNonce,
} from "@gadgets/gatekeeper-kit/connect-handshake";
import { CONNECT_TIMEOUT_MS, generateNonce } from "@gadgets/gatekeeper-kit/connect-nonce";
import {
  workerVersionTag,
  type AccountDescription,
  type ActionKind,
  type ApprovalQueue,
  type Gatekeeper,
  type GatekeeperConnectCallback,
  type GatekeeperConnectOptions,
  type GatekeeperUser,
  type GatekeeperUserVerifier,
  type GatekeeperVendor as GatekeeperVendorIface,
  type HookController,
  type HookInitiator,
  type HookTargetMetadata,
  type ResourceDescription,
  type SupportedResource,
  type VendorDescription,
} from "@gadgets/workshop-shared/gatekeeper";
import {
  MAX_BODY_BYTES, DeliveryError, parseDelivery, verifySignature, type Delivery,
} from "./delivery.js";
import TYPES_CODE from "./types.txt";

const RESOURCE_ID = "octopus.inbox";
const RESOURCE_URL = "octopus://inbox";
/** Shortest and longest shared secret accepted, in characters. */
const SECRET_MIN = 32;
const SECRET_MAX = 256;
/** How long a delivery's id is remembered for dedupe. Longer than the clock skew by far. */
const SEEN_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
const SEEN_PREFIX = "seen:";
const SECRET_KEY = "secret";
const CALLBACK_KEY = "callback";

const logger = createLogger({ component: "gatekeeper.octopus" });

/** The vendor's icon: a plain octopus-free outline mark, drawn inline so no asset is fetched. */
const OCTOPUS_AVATAR = {
  url: "data:image/svg+xml," + encodeURIComponent(
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2'>" +
    "<circle cx='12' cy='9' r='6'/><path d='M8 15l-3 6M12 15v6M16 15l3 6'/></svg>",
  ),
};

/** The hook's delivery, as the Gadget's `InboxReceiver` takes it. */
export type OctopusDeliveryMessage = Delivery & { receivedAt: number };

/** The Gadget-side hook: the `InboxReceiver` the Gadget hands to `onDelivery`. */
export interface OctopusInboxHook extends RpcTarget {
  receiveDelivery(delivery: OctopusDeliveryMessage): Promise<void>;
}

type HookTarget = OctopusInboxHook;
type HookStub = RpcStub<OctopusInboxHook>;

function baseUrl(env: Cloudflare.Env): string {
  return (env.BASE_URL ?? "http://localhost:8787/gatekeeper/octopus").replace(/\/+$/, "");
}

// ---------------------------------------------------------------------------
// HTTP: the connect form and the signed webhook.

export default {
  async fetch(req: Request, env: Cloudflare.Env, ctx: ExecutionContext): Promise<Response> {
    const base = baseUrl(env);
    const url = new URL(req.url);
    const path = url.pathname.slice(new URL(base).pathname.replace(/\/$/, "").length);
    const connect = /^\/connect\/([0-9a-f]{64})(?:\/([0-9a-f]{64}))?$/.exec(path);
    if (connect) {
      const [, id] = connect;
      const account = accountStub(ctx, id);
      if (!account) return htmlResponse(INVALID_LINK_HTML, 400);
      if (req.method === "GET") {
        const nonce = connect[2];
        if (!nonce || !(await account.isAwaitingSecret(nonce))) return htmlResponse(INVALID_LINK_HTML, 400);
        return formPageResponse(secretFormHtml(`${base}/connect/${id}`, nonce));
      }
      if (req.method === "POST") {
        const form = await readConnectForm(req, { origin: base });
        if (form instanceof Response) return form;
        const nonce = form.get(CONNECT_FORM_NONCE_FIELD) ?? "";
        try {
          const { handoff } = await account.acceptSecret(nonce, form.get("secret") ?? "");
          return htmlResponse(connectHandoffPageHtml(handoff));
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          return formPageResponse(secretFormHtml(`${base}/connect/${id}`, nonce, message), 400);
        }
      }
      return new Response("Method Not Allowed", { status: 405 });
    }

    const webhook = /^\/webhook\/([0-9a-f]{64})$/.exec(path);
    if (webhook) {
      if (req.method !== "POST") return new Response("Method Not Allowed", { status: 405 });
      const account = accountStub(ctx, webhook[1]);
      if (!account) return new Response("Not Found", { status: 404 });
      let body: Uint8Array;
      try {
        body = await readBytesCapped(req, MAX_BODY_BYTES);
      } catch {
        return new Response("Payload Too Large", { status: 413 });
      }
      // The refusal comes back as a value: a DeliveryError thrown in the account would not keep its
      // class across the RPC boundary, so the status would be lost.
      const result = await account.receive({
        timestamp: req.headers.get("X-Octopus-Timestamp"),
        signature: req.headers.get("X-Octopus-Signature"),
        idempotencyKey: req.headers.get("Idempotency-Key"),
      }, body);
      return new Response(result.message, { status: result.status });
    }
    return new Response("Not Found", { status: 404 });
  },
};

/** The account stub a URL names, or undefined for an id the namespace never minted. */
function accountStub(ctx: ExecutionContext, id: string): DurableObjectStub<OctopusAccount> | undefined {
  try {
    return ctx.exports.OctopusAccount.get(ctx.exports.OctopusAccount.idFromString(id));
  } catch {
    return undefined;
  }
}

function secretFormHtml(action: string, nonce: string, error?: string): string {
  return connectFormHtml({
    title: "Connect Octopus OS",
    intro: "Paste the shared secret of the Octopus OS interface that will push to this account. "
      + "Octopus OS signs each delivery with it, and this gatekeeper checks the signature.",
    action,
    nonce,
    fields: [{ name: "secret", label: "Shared secret", secret: true, placeholder: "Octopus OS interface secret" }],
    submitLabel: "Connect",
    ...(error !== undefined ? { error } : {}),
  });
}

// ---------------------------------------------------------------------------
// The Gadget-side delivery: a persistent stub the hook's controller carries, which delivers a
// queued message to the callback of the firing the initiator started.

@validateRpc()
export class OctopusHookDelivery extends RpcTarget implements HookDelivery<HookTarget, OctopusDeliveryMessage> {
  async deliver(callback: RpcStub<HookTarget>, _approvalQueue: RpcStub<ApprovalQueue>,
                message: OctopusDeliveryMessage): Promise<void> {
    // Approval happens in the Gadget's panel, not here, so nothing is observed or authorized.
    await callback.receiveDelivery(message);
  }
}

// ---------------------------------------------------------------------------
// The account: the shared secret, the connect flow, the enabled hooks and the dedupe record.

type HookRegistration = Record<string, never>;

/** What the account answers a signed push with: the HTTP status and its reason. */
export type ReceiveResult = { status: 200 | 202 | 400 | 401 | 413 | 415; message: string };

@validateRpc()
export class OctopusAccount extends DurableObject<Cloudflare.Env> {
  readonly #hooks = new HookRegistry<HookTarget, OctopusDeliveryMessage, HookRegistration>(
    this.ctx.storage.kv,
    () => logger.warn("dropped an Octopus delivery after repeated delivery failures", { event: "delivery.dropped" }),
  );

  /** Whether the account has its secret, which means the connect flow has finished. */
  #connected(): boolean {
    return this.ctx.storage.kv.get(SECRET_KEY) !== undefined;
  }

  /** Arms a new connect flow, with the callback that completes it. */
  async setCallback(callback: Fetcher<GatekeeperConnectCallback>, initiationNonce: string): Promise<void> {
    await this.ctx.storage.setAlarm(Date.now() + CONNECT_TIMEOUT_MS);
    this.ctx.storage.kv.put(CALLBACK_KEY, callback);
    putInitiation(this.ctx.storage.kv, initiationNonce, Date.now());
  }

  /** Whether `initiationNonce` names a connect flow still waiting for its secret. */
  async isAwaitingSecret(initiationNonce: string): Promise<boolean> {
    if (this.#connected()) return false;
    const stored = this.ctx.storage.kv.get<StoredNonce>("nonce");
    return stored?.stage === "initiation" && stored.expiresAt > Date.now() && stored.value === initiationNonce;
  }

  /**
   * Takes the shared secret from the connect form and completes the connection. The form's nonce is
   * consumed here, so a second submission for the same link is refused.
   * @returns The handoff page's ticket, which the Workshop redeems to activate the connection.
   * @throws {Error} When the link is stale or the secret is out of range.
   */
  async acceptSecret(initiationNonce: string, secret: string): Promise<{ handoff: unknown }> {
    if (secret.length < SECRET_MIN || secret.length > SECRET_MAX) {
      throw new Error(`The shared secret must be ${SECRET_MIN} to ${SECRET_MAX} characters.`);
    }
    const now = Date.now();
    const oauthNonce = advanceToOAuth(this.ctx.storage.kv, initiationNonce, now);
    if (oauthNonce === null || claimOAuth(this.ctx.storage.kv, oauthNonce, now) === null) {
      throw new Error("This connect link has expired or was already used. Start the connection again.");
    }
    this.ctx.storage.kv.put(SECRET_KEY, secret);
    const callback = this.ctx.storage.kv.get<Fetcher<GatekeeperConnectCallback>>(CALLBACK_KEY);
    if (!callback) throw new Error("This connect link has expired. Start the connection again.");
    let handoff: unknown;
    try {
      handoff = await callback.complete(this.ctx.exports.OctopusUser({ props: { accountId: this.ctx.id.toString() } }));
    } catch (error) {
      // A connection the Workshop never took leaves its secret with nobody: drop it.
      this.ctx.storage.kv.delete(SECRET_KEY);
      throw error;
    }
    this.ctx.storage.kv.delete(CALLBACK_KEY);
    await this.ctx.storage.deleteAlarm();
    return { handoff };
  }

  /**
   * Verifies a signed push and queues it for the enabled hooks.
   * @returns "accepted" for a new delivery, "duplicate" for one already seen.
   * @throws {DeliveryError} When the signature, timestamp, envelope, size or kind is refused.
   */
  async receive(
    headers: { timestamp: string | null; signature: string | null; idempotencyKey: string | null },
    body: Uint8Array,
  ): Promise<ReceiveResult> {
    const secret = this.ctx.storage.kv.get<string>(SECRET_KEY);
    if (secret === undefined) return { status: 401, message: "This account is not connected." };
    const now = Date.now();
    try {
      await verifySignature(secret, headers.timestamp, headers.signature, body, now);
      const delivery = parseDelivery(body, headers.idempotencyKey);
      const result = this.ctx.storage.transactionSync((): ReceiveResult => {
        const key = SEEN_PREFIX + delivery.id;
        if (this.ctx.storage.kv.get(key) !== undefined) return { status: 200, message: "duplicate" };
        this.ctx.storage.kv.put(key, now);
        for (const [hookKey] of this.#hooks.entries()) {
          this.#hooks.enqueue(hookKey, delivery.id, { ...delivery, receivedAt: now }, now);
        }
        return { status: 202, message: "accepted" };
      });
      // Bring the alarm forward so the queued message is delivered now (HookRegistry contract).
      if (result.status === 202) await this.ctx.storage.setAlarm(now);
      return result;
    } catch (error) {
      if (error instanceof DeliveryError) return { status: error.status, message: error.message };
      throw error;
    }
  }

  /** Enables a hook: the Gadget's callback, held through its initiator and the persistent delivery. */
  enableHook(key: string, initiator: Fetcher<HookInitiator<HookTarget>>,
             delivery: RpcStub<OctopusHookDelivery>): void {
    this.ctx.storage.transactionSync(() => {
      this.#hooks.set(key, {}, { delivery, initiator } as never);
    });
  }

  /** Disables a hook, dropping its undelivered messages. */
  async disableHook(key: string): Promise<void> {
    this.#hooks.remove(key);
    await this.#reschedule();
  }

  /** Drops the account's secret, hooks and records: the connection is gone. */
  async revoke(): Promise<void> {
    for (const [key] of this.#hooks.entries()) this.#hooks.remove(key);
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
  }

  async alarm(): Promise<void> {
    if (!this.#connected()) {
      // The connect flow never finished in time.
      this.ctx.storage.kv.delete(CALLBACK_KEY);
      return;
    }
    const now = Date.now();
    for (const [key, at] of this.ctx.storage.kv.list<number>({ prefix: SEEN_PREFIX })) {
      if (now - at > SEEN_RETENTION_MS) this.ctx.storage.kv.delete(key);
    }
    await this.#hooks.run(now);
    await this.#reschedule();
  }

  async #reschedule(): Promise<void> {
    const next = this.#hooks.nextDue();
    if (next !== undefined) await this.ctx.storage.setAlarm(next);
  }
}

// ---------------------------------------------------------------------------
// The hook controller, bound through the Connections page.

@validateRpc()
export class OctopusHookController extends WorkerEntrypoint<Cloudflare.Env,
  { accountId: string; key: string; delivery: RpcStub<OctopusHookDelivery> }>
  implements HookController<HookTarget> {
  /** Enables the hook, recording its initiator with the account that owns it. */
  async enable(initiator: Fetcher<HookInitiator<HookTarget>>, _target: HookTargetMetadata): Promise<void> {
    const { accountId, key, delivery } = this.ctx.props;
    const account = this.ctx.exports.OctopusAccount.get(this.ctx.exports.OctopusAccount.idFromString(accountId));
    // @ts-expect-error Worker RPC's mapped types can't relate a stub taking an ApprovalQueue to itself.
    await account.enableHook(key, initiator, delivery);
  }

  /** Disables the hook; the account forgets it and its queued deliveries. */
  async disable(): Promise<void> {
    const { accountId, key } = this.ctx.props;
    await this.ctx.exports.OctopusAccount.get(this.ctx.exports.OctopusAccount.idFromString(accountId)).disableHook(key);
  }
}

// ---------------------------------------------------------------------------
// The per-binding Gatekeeper: its session offers the Gadget `onDelivery`.

export type OctopusSession = {
  /** Asks the user to enable delivery to `hook`, which then receives every approved-for-review push. */
  onDelivery(hook: HookStub): Promise<void>;
};

/** The session a Gadget opens on its binding: it binds the inbox hook through the approval queue. */
@validateRpc()
export class OctopusSessionImpl extends RpcTarget implements OctopusSession {
  readonly #exports: Cloudflare.Exports;
  readonly #accountId: string;
  readonly #queue: RpcStub<ApprovalQueue>;
  readonly #restoreDelivery: () => Promise<RpcStub<OctopusHookDelivery>>;

  constructor(exports: Cloudflare.Exports, accountId: string, queue: RpcStub<ApprovalQueue>,
              restoreDelivery: () => Promise<RpcStub<OctopusHookDelivery>>) {
    super();
    this.#exports = exports;
    this.#accountId = accountId;
    this.#queue = queue;
    this.#restoreDelivery = restoreDelivery;
  }

  /** Binds `hook` as an inbox hook the user can enable in Connections. */
  async onDelivery(hook: HookStub): Promise<void> {
    // Persistent, so the registry can deliver through it after this call returns.
    using delivery = await this.#restoreDelivery();
    const controller = this.#exports.OctopusHookController({ props: {
      accountId: this.#accountId,
      key: crypto.randomUUID(),
      delivery,
    } });
    await this.#queue.bindHook(
      // @ts-expect-error Workers widens the controller's hook type across bindHook RPC.
      controller,
      hook,
      { title: "Octopus OS deliveries", description: "Send each Octopus OS delivery to this Gadget's approval panel." },
    );
  }

  [Symbol.dispose](): void {
    this.#queue[Symbol.dispose]?.();
  }
}

@validateRpc()
export class OctopusGatekeeper extends DurableObject<Cloudflare.Env, { accountId: string }>
  implements Gatekeeper<OctopusSession> {
  /** Describes the Octopus OS inbox resource. */
  async describe(): Promise<ResourceDescription> {
    return {
      url: RESOURCE_URL,
      title: "Octopus OS inbox",
      snippet: "Artifacts Octopus OS delivers, held for approval before they join a document.",
      suggestedBindingName: "OCTOPUS",
      tsType: "OctopusSession",
      hookTsType: "OctopusInboxHook",
    };
  }

  /** Returns the agent-facing session declarations. */
  async getTypeScriptTypes(): Promise<string> {
    return TYPES_CODE;
  }

  /** Octopus deliveries need no auto-approval; each waits in the approval panel. */
  async getAutoApprovableActions(): Promise<ActionKind[]> {
    return [];
  }

  /** Opens the session the Gadget uses to bind its inbox hook. */
  async startSession(approvalQueue: RpcStub<ApprovalQueue>): Promise<OctopusSession> {
    return new OctopusSessionImpl(this.ctx.exports, this.ctx.props.accountId, approvalQueue.dup(),
      () => this.ctx.restore({ type: "octopus-delivery" }));
  }

  /** Restores the persistent delivery stub a session made. */
  [restore](params: { type?: unknown }): OctopusHookDelivery {
    if (params?.type !== "octopus-delivery") throw new Error("Unknown restore params.");
    return new OctopusHookDelivery();
  }

  /** The inbox has no observation to authorize, so every observer may see what it reports. */
  async addObserver(_id: string, _user: Fetcher<GatekeeperUserVerifier>): Promise<void> {}

  /** Removes an observer; none is retained. */
  async removeObserver(_id: string): Promise<void> {}

  /** Allows every observer, since the gatekeeper has no observation of its own. */
  async verifyObserverAccess(
    observers: { id: string; verifier: Fetcher<GatekeeperUserVerifier> }[],
    _subresources: string[],
  ): Promise<{ allowedObserverIds: string[] }> {
    return { allowedObserverIds: observers.map(observer => observer.id) };
  }

  /** Nothing is historical here. */
  async getHistoricalSubresources(): Promise<string[]> {
    return [];
  }

  /** The inbox submits no actions. */
  applyAction(_action: number): Promise<void> {
    throw new Error("The Octopus OS inbox implements no actions.");
  }

  /** The inbox submits no actions. */
  rejectAction(_action: number): Promise<void> {
    throw new Error("The Octopus OS inbox implements no actions.");
  }

  /** The inbox submits no actions. */
  revertAction(_action: number): Promise<void> {
    throw new Error("The Octopus OS inbox implements no actions.");
  }
}

// ---------------------------------------------------------------------------
// The user entrypoint for one connected account.

@validateRpc()
export class OctopusUser extends WorkerEntrypoint<Cloudflare.Env, { accountId: string }>
  implements GatekeeperUser {
  /** Describes the connected account. */
  async describe(): Promise<AccountDescription> {
    return { displayName: "Octopus OS", avatar: OCTOPUS_AVATAR };
  }

  /** The inbox is the account's one resource. */
  async getSupportedResources(): Promise<SupportedResource[]> {
    return [{
      id: RESOURCE_ID,
      urlPattern: RESOURCE_URL,
      title: "Octopus OS inbox",
      description: "Artifacts Octopus OS delivers, held for approval before they join a document.",
      connectable: true,
    }];
  }

  /** Returns the inbox's gatekeeper class for this account. */
  async getGatekeeperClassFor(url: string): Promise<{
    class: DurableObjectClass<Gatekeeper<any>>;
    resource: SupportedResource;
  }> {
    if (url !== RESOURCE_URL) throw new Error(`Unknown Octopus OS resource: ${url}`);
    return {
      class: this.ctx.exports.OctopusGatekeeper({ props: { accountId: this.ctx.props.accountId } }) as unknown as DurableObjectClass<Gatekeeper<any>>,
      resource: (await this.getSupportedResources())[0],
    };
  }

  /** The inbox is not configured by URL. */
  startResourceConfigurator(): never {
    throw new Error("The Octopus OS inbox has no resource configurator.");
  }

  /** There are no grantable scopes to expand. */
  async ensureResources(_resourceTypeIds: string[]): Promise<{ url?: string }> {
    return {};
  }

  /** Drops the account's secret and hooks. */
  async revoke(): Promise<void> {
    await this.#account().revoke();
  }

  /** Reconnecting is disconnect and connect again, not an OAuth refresh. */
  reconnect(): Promise<{ url: string }> {
    throw new Error("Octopus OS connections cannot be reconnected; disconnect and connect again.");
  }

  /** Reconnecting is not supported, so there is never a staged grant to commit. */
  commitReconnect(_stageId: string): Promise<void> {
    throw new Error("Octopus OS connections cannot be reconnected; disconnect and connect again.");
  }

  /** The account has no sign-in identity. */
  async getAuthenticatedEmail(): Promise<string | null> {
    return null;
  }

  /** Mints the trivial verifier: the account's inbox checks no identity of its own. */
  @skipRpcValidation()
  async getVerifier(): Promise<Fetcher<GatekeeperUserVerifier>> {
    return this.ctx.exports.OctopusVerifier({});
  }

  #account(): DurableObjectStub<OctopusAccount> {
    return this.ctx.exports.OctopusAccount.get(this.ctx.exports.OctopusAccount.idFromString(this.ctx.props.accountId));
  }
}

@validateRpc()
export class OctopusVerifier extends WorkerEntrypoint<Cloudflare.Env> implements GatekeeperUserVerifier {
  verify(): void {}
}

// ---------------------------------------------------------------------------
// The vendor: starts a connection.

@validateRpc()
export class GatekeeperVendor extends WorkerEntrypoint<Cloudflare.Env> implements GatekeeperVendorIface {
  /** Describes the Octopus OS vendor. */
  async describe(): Promise<VendorDescription> {
    return {
      displayName: "Octopus OS",
      url: "https://github.com/",
      tagline: "Receive artifacts from Octopus OS for approval",
      description: "Connect an Octopus OS interface with its shared secret. Each artifact it delivers waits "
        + "in the Octopus OS approval panel until a person approves it.",
    };
  }

  /** The version tag of this Worker's running version, for the deployment's admins. */
  async versionTag(): Promise<string | undefined> {
    return workerVersionTag(this.env);
  }

  /** Starts a connection: mints an account and returns the link to its secret form. */
  async connectAccount(callback: Fetcher<GatekeeperConnectCallback>,
                       _options?: GatekeeperConnectOptions): Promise<{ url: string }> {
    const id = this.ctx.exports.OctopusAccount.newUniqueId();
    const nonce = generateNonce();
    await this.ctx.exports.OctopusAccount.get(id).setCallback(callback, nonce);
    return { url: `${baseUrl(this.env)}/connect/${id.toString()}/${nonce}` };
  }

  /** The inbox is the one resource. */
  async getSupportedResources(_options?: { userId?: string }): Promise<SupportedResource[]> {
    return [{
      id: RESOURCE_ID,
      urlPattern: RESOURCE_URL,
      title: "Octopus OS inbox",
      description: "Artifacts Octopus OS delivers, held for approval before they join a document.",
      connectable: true,
    }];
  }

  /** The TypeScript declarations of the Octopus OS session. */
  async getTypeScriptTypes(): Promise<string> {
    return TYPES_CODE;
  }
}
