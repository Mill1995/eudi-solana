// Side-effect-only import: `@openwallet-foundation/askar-nodejs` registers the native Askar
// backend on load (its index calls `NativeAskar.register`). This MUST be evaluated before
// `@credo-ts/askar` is imported anywhere — that package binds `import { askar }` from the
// (CommonJS) askar-shared module, and a CJS→ESM named import is snapshotted once, so the native
// backend has to be registered before that snapshot is taken. Importing this module first
// guarantees the ordering.
import "@openwallet-foundation/askar-nodejs";
