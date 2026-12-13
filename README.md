# nostr-receipt-mesh

Zero-dependency Node.js (>=22) reference implementation for publishing tamper-evident, hash-only verification receipts, verifiable agent education badges (NIP-58), zero-local-key remote bunker signing requests (NIP-46), and compliance-guarded brand notes (NIP-36 / NIP-05) over Nostr.

## Requirements

- Node.js >= 22
- Zero external dependencies (`node:crypto` only)
- MIT license

## Quick start

```bash
npm test
```

## Capabilities

1. **Hash-only memory receipts (`buildMemfileReceiptEvent`):** Emits NIP-01 `kind: 30078` attestations carrying `record_sha256`, `content_sha256`, and optional `parentRecordId` with `privatePayloadRedacted: true` and `authorityGranted: false`. Rejects `synthetic: true` records in `production` mode.
2. **Verifiable agent education badges (`buildUniversityPoeBadgeEvents`, `buildPoeRevocationEvent`):** Emits NIP-58 `kind: 30009` badge definitions and `kind: 8` awards pinned to an exam receipt digest and independent grader ID, plus `kind: 5` revocations. Blocks unverified exams and self-grading.
3. **Zero-local-key remote signing (`buildCleonNip46SignRequest`, `verifyCleonBunkerResponse`):** Builds NIP-46 `sign_event` RPC envelopes so execution/audit hosts never hold an `nsec` locally (`localNsecPresent: false`). Rejects self-signing, expired leases, pubkey mismatches, and tampered event IDs.
4. **Omnichannel brand & 21+ guard (`buildOmnichannelNostrNote`, `buildDreamnetNip05Manifest`):** Pure BIP-173 bech32 `npub` decoding (`npubToHex`), dedicated-brand-key isolation (blocks accidental personal owner key reuse), NIP-36 `21+` content warnings, post-cliff hemp-THC claim refusal, and `/.well-known/nostr.json` manifest generation.

## License

MIT
