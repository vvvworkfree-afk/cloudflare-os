// The `restore` symbol a Durable Object's `[restore](params)` method is keyed by, from the
// `cloudflare:workers` module the gadget runtime supplies. The experimental Workers types this
// package checks against predate it, so it is declared on their module namespace here, for the
// server program, where a gadget's persistent stubs are made (see `ctx.restore`).
declare namespace CloudflareWorkersModule {
  export const restore: unique symbol;
}
