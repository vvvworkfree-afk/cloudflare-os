import {
  CAPNWEB_VALIDATE_BUILD, OBSERVABILITY, bindings, defineGadgetsWorker, textModules,
  type DurableObjectMigration, type WranglerExtras,
} from "@gadgets/scripts/worker-config";

export default defineGadgetsWorker({
  name: "gatekeeper-octopus",
  entrypoint: ".wrangler/validate/src/index.ts",
  // The hook's persistent delivery stub is stored in the account's KV.
  compatibilityFlags: ["allow_irrevocable_stub_storage", "nodejs_als"],
  env: {
    // The public base URL the connect form and webhook are served under, set by the deployment.
    BASE_URL: bindings.text("http://localhost:8787/gatekeeper/octopus"),
  },
  observability: OBSERVABILITY,
});

export const wrangler = {
  build: CAPNWEB_VALIDATE_BUILD,
  rules: textModules(["**/*.txt"]),
} satisfies WranglerExtras;

/** Both Durable Objects are reached through ctx.exports; no binding is required. */
export const migrations: DurableObjectMigration[] = [
  { tag: "v0", new_sqlite_classes: ["OctopusAccount", "OctopusGatekeeper"] },
];
