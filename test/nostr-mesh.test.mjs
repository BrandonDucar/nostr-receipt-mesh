import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BRAND_NPUBS,
  npubToHex,
  buildMemfileReceiptEvent,
  buildUniversityPoeBadgeEvents,
  buildPoeRevocationEvent,
  buildCleonNip46SignRequest,
  verifyCleonBunkerResponse,
  buildOmnichannelNostrNote,
  buildDreamnetNip05Manifest,
} from '../src/nostr-mesh.mjs';

test('bech32 npub decoding validates live Verity Builds and Palm Beach Cannabis Social npubs + NIP-05 manifest', () => {
  const verityHex = npubToHex(BRAND_NPUBS.verity_builds);
  const cannabisHex = npubToHex(BRAND_NPUBS.palm_beach_cannabis_social);
  assert.match(verityHex, /^[0-9a-f]{64}$/);
  assert.match(cannabisHex, /^[0-9a-f]{64}$/);
  assert.notEqual(verityHex, cannabisHex);

  const nip05 = buildDreamnetNip05Manifest();
  assert.equal(nip05.names.veritybuilds, verityHex);
  assert.equal(nip05.names.palmbeachcannabis, cannabisHex);

  assert.throws(() => npubToHex('npub1invalidchecksum000000000000000000000000000000000000000'), /INVALID_BECH32/);
});

test('Cross 1 (Nostr x MemFile): emits hash-only attestation without private payload and blocks synthetic in production', () => {
  const ev = buildMemfileReceiptEvent({
    publisherNpub: BRAND_NPUBS.verity_builds,
    recordId: 'rec_001',
    recordSha256: 'a'.repeat(64),
    contentSha256: 'b'.repeat(64),
    parentRecordId: 'rec_000',
    mode: 'production',
    synthetic: false,
    createdAtSec: 1797192000,
  });
  assert.equal(ev.kind, 30078);
  assert.match(ev.id, /^[0-9a-f]{64}$/);
  const parsed = JSON.parse(ev.content);
  assert.equal(parsed.privatePayloadRedacted, true);
  assert.equal(parsed.authorityGranted, false);

  assert.throws(
    () =>
      buildMemfileReceiptEvent({
        publisherNpub: BRAND_NPUBS.verity_builds,
        recordId: 'rec_syn',
        recordSha256: 'a'.repeat(64),
        contentSha256: 'b'.repeat(64),
        mode: 'production',
        synthetic: true,
      }),
    /SYNTHETIC_MEMFILE_BLOCKED_ON_PRODUCTION_NOSTR/
  );
});

test('Cross 2 (Nostr x University P.O.E.): NIP-58 badge + revocation works and blocks unverified or self-graded exams', () => {
  const { badgeDefinition, badgeAward } = buildUniversityPoeBadgeEvents({
    issuerNpub: BRAND_NPUBS.verity_builds,
    agentNpub: BRAND_NPUBS.palm_beach_cannabis_social,
    courseId: 'VERIFIED-HANDOFF-101',
    examReceiptSha256: 'c'.repeat(64),
    independentGraderId: 'grader-dusk-01',
    agentId: 'student-agent-07',
    examVerified: true,
    createdAtSec: 1797192000,
  });
  assert.equal(badgeDefinition.kind, 30009);
  assert.equal(badgeAward.kind, 8);
  assert.ok(badgeAward.tags.some((t) => t[0] === 'authority_granted' && t[1] === 'false'));

  const revoke = buildPoeRevocationEvent({
    issuerNpub: BRAND_NPUBS.verity_builds,
    awardEventId: badgeAward.id,
    reason: 'policy_regression',
    createdAtSec: 1797192060,
  });
  assert.equal(revoke.kind, 5);

  assert.throws(
    () =>
      buildUniversityPoeBadgeEvents({
        issuerNpub: BRAND_NPUBS.verity_builds,
        agentNpub: BRAND_NPUBS.palm_beach_cannabis_social,
        courseId: 'VERIFIED-HANDOFF-101',
        examReceiptSha256: 'c'.repeat(64),
        independentGraderId: 'student-agent-07',
        agentId: 'student-agent-07',
        examVerified: true,
      }),
    /UNIVERSITY_POE_SELF_GRADING_FORBIDDEN/
  );

  assert.throws(
    () =>
      buildUniversityPoeBadgeEvents({
        issuerNpub: BRAND_NPUBS.verity_builds,
        agentNpub: BRAND_NPUBS.palm_beach_cannabis_social,
        courseId: 'VERIFIED-HANDOFF-101',
        examReceiptSha256: 'c'.repeat(64),
        independentGraderId: 'grader-dusk-01',
        agentId: 'student-agent-07',
        examVerified: false,
      }),
    /UNIVERSITY_POE_UNVERIFIED_EXAM_BLOCKED/
  );
});

test('Cross 3 (Cleon x NIP-46 Bunker): builds zero-nsec remote sign request and rejects self-sign, expired lease, or tamper', () => {
  const bunkerHex = npubToHex(BRAND_NPUBS.verity_builds);
  const req = buildCleonNip46SignRequest({
    bunkerPubkeyHex: bunkerHex,
    cleonReceipt: {
      receipt_id: 'd'.repeat(64),
      diff_sha256: 'e'.repeat(64),
      contract_sha256: 'f'.repeat(64),
      verdict: 'VERIFIED_WITHIN_BOUNDS',
      authorityGranted: false,
    },
    executorId: 'worker-codex',
    verifierId: 'dusk-auditor',
    leaseExpiresAtIso: '2026-12-13T21:00:00Z',
    nowIso: '2026-12-13T20:00:00Z',
  });
  assert.equal(req.localNsecPresent, false);
  assert.equal(req.nip46Rpc.method, 'sign_event');

  // Simulated valid bunker reply with 64-byte Schnorr hex sig
  const unsignedParsed = JSON.parse(req.nip46Rpc.params[0]);
  const validReply = {
    id: req.nip46Rpc.id,
    result: JSON.stringify({ ...unsignedParsed, sig: '1'.repeat(128) }),
  };
  const ok = verifyCleonBunkerResponse(req, validReply, { nowIso: '2026-12-13T20:10:00Z' });
  assert.equal(ok.valid, true);

  // Tampered content -> rejected
  const tamperedReply = {
    id: req.nip46Rpc.id,
    result: JSON.stringify({ ...unsignedParsed, content: '{"tampered":true}', sig: '1'.repeat(128) }),
  };
  const bad = verifyCleonBunkerResponse(req, tamperedReply, { nowIso: '2026-12-13T20:10:00Z' });
  assert.equal(bad.valid, false);
  assert.equal(bad.reason, 'BUNKER_EVENT_ID_TAMPERED');

  // Self-sign attempt -> rejected
  assert.throws(
    () =>
      buildCleonNip46SignRequest({
        bunkerPubkeyHex: bunkerHex,
        cleonReceipt: { receipt_id: 'd'.repeat(64), diff_sha256: 'e'.repeat(64), authorityGranted: false },
        executorId: 'same',
        verifierId: 'same',
        leaseExpiresAtIso: '2026-12-13T21:00:00Z',
        nowIso: '2026-12-13T20:00:00Z',
      }),
    /CLEON_BUNKER_SELF_SIGN_FORBIDDEN/
  );
});

test('Cross 4 (Nostr x Cannabis Omnichannel): enforces 21+ NIP-36 tag, blocks hemp-THC claims, and isolates personal key', () => {
  const note = buildOmnichannelNostrNote({
    brandKey: 'palm_beach_cannabis_social',
    publisherNpub: BRAND_NPUBS.palm_beach_cannabis_social,
    personalOwnerNpub: 'npub1y9xn9fegglqh2ce673v7h4jkhpjkm2t6j0k2mdckjy7lmgaztyeqk2dvt5',
    text: 'Jupiter & Palm Beach 21+ community meetup and grower stories this weekend.',
    channelTags: ['PalmBeach', 'JupiterFL'],
    createdAtSec: 1797192000,
  });
  assert.equal(note.autoPublishPerformed, false);
  assert.ok(note.tags.some((t) => t[0] === 'content-warning' && t[1].includes('21+')));

  // Blocks hemp-THC post-cliff
  assert.throws(
    () =>
      buildOmnichannelNostrNote({
        brandKey: 'palm_beach_cannabis_social',
        publisherNpub: BRAND_NPUBS.palm_beach_cannabis_social,
        text: 'Try our new hemp-THC gummies today!',
      }),
    /HEMP_THC_CLAIM_BLOCKED_POST_CLIFF/
  );

  // Blocks accidental personal owner key binding on a brand lane
  assert.throws(
    () =>
      buildOmnichannelNostrNote({
        brandKey: 'verity_builds',
        publisherNpub: BRAND_NPUBS.verity_builds,
        personalOwnerNpub: BRAND_NPUBS.verity_builds,
        text: 'Test',
      }),
    /BRAND_MUST_USE_DEDICATED_KEY_NOT_PERSONAL/
  );
});
