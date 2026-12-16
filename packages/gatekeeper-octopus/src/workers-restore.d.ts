// The runtime exports `restore`, which a Durable Object's `[restore](params)` method is keyed by.
// The experimental Workers types this package checks against predate it, so it is declared on the
// `cloudflare:workers` module's namespace here (that module is `export =`, so a plain module
// augmentation does not merge).
declare namespace CloudflareWorkersModule {
  export const restore: unique symbol;
}
