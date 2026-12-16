// The approval panel: the deliveries Octopus OS pushed into this document, listed beside the
// editor until someone approves them (their text then joins the document) or rejects them. It is
// opened from the top bar, where its count of pending deliveries shows, and it never shows a
// delivery's text as HTML.

import { el } from "@gadgets/bundled-blueprints/libraries/ui/client";
import type { GadgetStub, InboxItem } from "./protocol.ts";

const REFRESH_MS = 5000;

export const INBOX_CSS = `
.inbox-btn { gap: 6px; padding: 0 10px; font: 500 13px var(--font-ui); }
.inbox-count { min-width: 18px; height: 18px; padding: 0 5px; border-radius: 9px; font: 600 11px var(--font-ui);
  display: inline-flex; align-items: center; justify-content: center; background: var(--accent); color: #fff; }
.inbox-count:empty, .inbox-count[data-zero] { display: none; }
.inbox { position: fixed; top: calc(var(--bar-h, 48px) + 8px); right: 12px; bottom: 12px; z-index: 30; width: min(380px, calc(100vw - 24px));
  display: flex; flex-direction: column; border-radius: 12px; background: var(--raised); color: var(--text);
  box-shadow: var(--shadow-pop); border: 1px solid var(--line); font: 13px/1.45 var(--font-ui); }
.inbox.hidden { display: none; }
.inbox-head { display: flex; align-items: center; justify-content: space-between; padding: 12px 14px; border-bottom: 1px solid var(--line); }
.inbox-head h2 { margin: 0; font: 600 14px var(--font-ui); }
.inbox-close { border: 0; background: transparent; color: var(--muted); font: inherit; cursor: pointer; padding: 4px 6px; border-radius: 6px; }
.inbox-close:hover { background: var(--hover, rgba(127,127,127,.12)); color: var(--text); }
.inbox-list { list-style: none; margin: 0; padding: 6px; max-height: 40%; overflow-y: auto; border-bottom: 1px solid var(--line); }
.inbox-item { display: flex; width: 100%; align-items: center; gap: 8px; padding: 8px 9px; border: 0; border-radius: 8px;
  background: transparent; color: inherit; font: inherit; text-align: left; cursor: pointer; }
.inbox-item:hover, .inbox-item[aria-current="true"] { background: var(--hover, rgba(127,127,127,.12)); }
.inbox-item .inbox-name { flex: 1 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 500; }
.inbox-pill { flex: 0 0 auto; padding: 1px 7px; border-radius: 999px; font-size: 11px; background: var(--chip, rgba(127,127,127,.14)); color: var(--text-2); }
.inbox-pill[data-status="pending"] { background: color-mix(in srgb, var(--accent) 18%, transparent); color: var(--accent); }
.inbox-pill[data-status="approved"] { color: #1e7a3c; }
.inbox-pill[data-status="rejected"] { color: var(--muted); }
.inbox-detail { flex: 1 1 auto; min-height: 0; display: flex; flex-direction: column; padding: 12px 14px; gap: 10px; overflow: hidden; }
.inbox-empty { color: var(--muted); margin: auto; text-align: center; }
.inbox-meta { margin: 0; color: var(--muted); font-size: 12px; }
.inbox-preview { flex: 1 1 auto; min-height: 120px; margin: 0; padding: 10px; overflow: auto; white-space: pre-wrap; word-break: break-word;
  border-radius: 8px; background: var(--bg); border: 1px solid var(--line); font: 12px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; }
.inbox-actions { display: flex; gap: 8px; justify-content: flex-end; }
.inbox-actions button { height: 32px; padding: 0 14px; border-radius: 8px; border: 1px solid var(--line); background: var(--bg);
  color: var(--text); font: 500 13px var(--font-ui); cursor: pointer; }
.inbox-actions button.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
.inbox-actions button:disabled { opacity: .5; cursor: default; }
.inbox-error { color: #b42318; margin: 0; font-size: 12px; }
.inbox-enable { margin-left: auto; margin-right: 8px; height: 28px; padding: 0 10px; border-radius: 8px; border: 1px solid var(--line); background: var(--bg); color: var(--text); font: 500 12px var(--font-ui); cursor: pointer; }
.inbox-enable:disabled { opacity: .5; cursor: default; }
.inbox-head + .inbox-meta { margin: 0; padding: 8px 14px 0; }
`;

const when = (ms: number) => new Date(ms).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const kb = (bytes: number) => bytes < 1024 ? `${bytes} B` : `${Math.round(bytes / 1024)} KB`;
const CLOSE_ICON = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>';

/**
 * The approval panel and its top-bar button, bound to the Gadget it shows. `actor` names the editor
 * that makes a decision, which the document records beside it.
 */
export function createInboxPanel(gadget: () => GadgetStub, actor: () => string) {
  const count = el("span", { class: "inbox-count", "aria-hidden": "true" });
  const button = el("button", {
    class: "tb inbox-btn", type: "button", "aria-haspopup": "dialog", "aria-expanded": "false", "aria-label": "Approvals",
  }, [el("span", { text: "Approvals" }), count]);

  const list = el("ul", { class: "inbox-list", "aria-label": "Deliveries" });
  const detail = el("div", { class: "inbox-detail", "aria-live": "polite" });
  const close = el("button", { class: "inbox-close", type: "button", "aria-label": "Close approvals", html: CLOSE_ICON });
  const enable = el("button", { class: "inbox-enable", type: "button", text: "Enable deliveries" });
  const notice = el("p", { class: "inbox-meta", role: "status" });
  const panel = el("aside", { class: "inbox hidden", role: "dialog", "aria-label": "Approvals" }, [
    el("div", { class: "inbox-head" }, [el("h2", { text: "Approvals" }), enable, close]),
    notice,
    list,
    detail,
  ]);

  let items: InboxItem[] = [];
  let selected: string | null = null;
  let busy = false;
  let error = "";
  let timer: ReturnType<typeof setInterval> | undefined;

  const pending = () => items.filter((item) => item.status === "pending").length;

  function render() {
    const waiting = pending();
    count.textContent = waiting ? String(waiting) : "";
    count.toggleAttribute("data-zero", waiting === 0);
    if (!items.some((item) => item.id === selected)) selected = items.find((item) => item.status === "pending")?.id ?? items[0]?.id ?? null;
    list.replaceChildren(...items.map((item) => el("li", {}, [el("button", {
      class: "inbox-item", type: "button", "aria-current": item.id === selected ? "true" : null,
      onclick: () => { selected = item.id; error = ""; render(); },
    }, [
      el("span", { class: "inbox-name", text: item.artifactId }),
      el("span", { class: "inbox-pill", "data-status": item.status, text: item.status }),
    ])])));
    if (!items.length) list.replaceChildren(el("li", { class: "inbox-empty", style: { padding: "10px" }, text: "No deliveries yet." }));
    detail.replaceChildren(...detailNodes());
  }

  function detailNodes(): Node[] {
    const item = items.find((candidate) => candidate.id === selected);
    if (!item) return [el("p", { class: "inbox-empty", text: "Deliveries from Octopus OS appear here for approval." })];
    const meta = item.status === "pending"
      ? `Received ${when(item.receivedAt)} · ${kb(item.bytes)} · not in the document until approved`
      : `${item.status === "approved" ? "Approved" : "Rejected"} by ${item.decidedBy ?? "an editor"} at ${when(item.decidedAt ?? item.receivedAt)}`;
    const nodes: Node[] = [
      el("h3", { style: { margin: "0", font: "600 14px var(--font-ui)" }, text: item.artifactId }),
      el("p", { class: "inbox-meta", text: meta }),
      el("pre", { class: "inbox-preview", text: item.preview + (item.bytes > item.preview.length ? "\n…" : "") }),
    ];
    if (error) nodes.push(el("p", { class: "inbox-error", role: "alert", text: error }));
    if (item.status === "pending") {
      nodes.push(el("div", { class: "inbox-actions" }, [
        el("button", { type: "button", disabled: busy, onclick: () => decide(item.id, "reject"), text: "Reject" }),
        el("button", { type: "button", class: "primary", disabled: busy, onclick: () => decide(item.id, "approve"), text: "Approve" }),
      ]));
    }
    return nodes;
  }

  async function refresh() {
    try {
      items = await gadget().getInbox();
      error = "";
    } catch (failure) {
      error = failure instanceof Error ? failure.message : "Could not load the deliveries.";
    }
    render();
  }

  async function decide(id: string, decision: "approve" | "reject") {
    busy = true;
    error = "";
    render();
    try {
      const by = actor();
      const updated = decision === "approve"
        ? await gadget().approveDelivery({ id, by })
        : await gadget().rejectDelivery({ id, by });
      items = items.map((item) => item.id === updated.id ? updated : item);
      if (decision === "approve") selected = null;
    } catch (failure) {
      error = failure instanceof Error ? failure.message : "The decision was not saved.";
    } finally {
      busy = false;
    }
    await refresh();
  }

  function setOpen(open: boolean) {
    panel.classList.toggle("hidden", !open);
    button.setAttribute("aria-expanded", String(open));
    clearInterval(timer);
    if (open) {
      timer = setInterval(() => { if (!busy) void refresh(); }, REFRESH_MS);
      void refresh();
    }
  }

  enable.addEventListener("click", async () => {
    enable.disabled = true;
    notice.textContent = "";
    try {
      await gadget().requestDeliveries();
      notice.textContent = "Enable the Octopus OS hook in Connections to start receiving deliveries.";
    } catch (failure) {
      notice.textContent = failure instanceof Error ? failure.message : "Could not ask for deliveries.";
    } finally {
      enable.disabled = false;
    }
  });
  button.addEventListener("mousedown", (event) => event.preventDefault());
  button.addEventListener("click", () => setOpen(panel.classList.contains("hidden")));
  close.addEventListener("click", () => { setOpen(false); button.focus(); });
  panel.addEventListener("keydown", (event) => { if (event.key === "Escape") { setOpen(false); button.focus(); } });

  return { button, panel, refresh, pendingCount: pending };
}
