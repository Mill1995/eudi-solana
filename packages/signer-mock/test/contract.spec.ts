import { runSignerContract } from "@eudi/signer-contract";

import { MockSigner } from "../src/mock-signer";

// Fixed 32-byte test scalar — the same bytes as the Rust smoke-test key, so the TS and Rust
// sides stay cross-checkable. Test-only; never a real key.
const TEST_SK = new Uint8Array([
  0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
  0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x20,
]);

// The whole point of P0-T09: the hand-rolled mock satisfies the SAME shared contract a real
// wallet signer must, with the suite imported unchanged. The mock signs the challenge bytes
// directly, so its binding predicate is plain UTF-8 equality; a real wallet would instead
// parse the KB-JWT payload's `nonce` claim out of `rawMessage`.
runSignerContract("MockSigner", {
  makeSigner: () => new MockSigner(TEST_SK),
  bindsChallenge: (rawMessage, challenge) => new TextDecoder().decode(rawMessage) === challenge,
});
