// DreamNet Nostr Receipt Mesh (Zero-Dependency Node.js ES Module)
// Four live crosses:
//   1. Nostr x MemFile Receipts (hash-only public provenance, zero private payload leakage)
//   2. Nostr x University P.O.E. (NIP-58 kind:30009/kind:8 verifiable agent badges + kind:5 revocation)
//   3. Cleon Triad x NIP-46 Nostr Bunker Signing (remote signing without ever touching nsec locally)
//   4. Nostr x Omnichannel Brand & Cannabis 21+ Guard (NIP-36 content-warning, hemp-THC block, NIP-05 map)

import crypto from 'node:crypto';

export const BRAND_NPUBS = Object.freeze({
  verity_builds: 'npub1pafx20v3tyq6w7k9k4xwfad594948lhmuhfry6srk0j45dnkyzfqca5jak',
  palm_beach_cannabis_social: 'npub1l3pawvw8na0d9urh0tds6dwurh3l4lf0dst8hrhqy94775s3ad7swhe4ma',
});

// Bech32 decoder (BIP-173) for converting npub -> 32-byte lowercase hex pubkey with zero dependencies
const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

function bech32Polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((b >>> i) & 1) chk ^= GEN[i];
    }
  }
  return chk;
}

function bech32HrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

export function npubToHex(npub) {
  if (typeof npub !== 'string' || !npub.startsWith('npub1')) {
    throw new Error('INVALID_NPUB_PREFIX');
  }
  const lower = npub.toLowerCase();
  const pos = lower.lastIndexOf('1');
  const hrp = lower.slice(0, pos);
  const dataPart = lower.slice(pos + 1);
  if (hrp !== 'npub' || dataPart.length < 7) throw new Error('INVALID_NPUB_FORMAT');

  const data = [];
  for (const ch of dataPart) {
    const idx = BECH32_CHARSET.indexOf(ch);
    if (idx === -1) throw new Error('INVALID_BECH32_CHAR');
    data.push(idx);
  }
  if (bech32Polymod([...bech32HrpExpand(hrp), ...data]) !== 1) {
    throw new Error('INVALID_BECH32_CHECKSUM');
  }

  // Convert 5-bit groups (excluding 6 checksum values) to 8-bit bytes
  const payload5 = data.slice(0, -6);
  let acc = 0;
  let bits = 0;
  const bytes = [];
  for (const val of payload5) {
    acc = (acc << 5) | val;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      bytes.push((acc >>> bits) & 0xff);
    }
  }
  if (bits >= 5 || ((acc << (8 - bits)) & 0xff) !== 0) {
    throw new Error('INVALID_BECH32_PADDING');
  }
  if (bytes.length !== 32) throw new Error('INVALID_PUBKEY_LENGTH');
  return Buffer.from(bytes).toString('hex');
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

export function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

// NIP-01 canonical event id: sha256(JSON.stringify([0, pubkey, created_at, kind, tags, content]))
export function computeNip01EventId({ pubkey, created_at, kind, tags, content }) {
  const serialized = JSON.stringify([0, pubkey, created_at, kind, tags, content]);
  return sha256Hex(serialized);
}

/**
 * CROSS 1: Nostr x MemFile Receipts (Hash-only public attestation; ZERO private payload leakage)
 */
export function buildMemfileReceiptEvent({
  publisherNpub,
  recordId,
  recordSha256,
  contentSha256,
  parentRecordId = null,
  status = 'REFERENCE_ONLY',
  synthetic = false,
  mode = 'production',
  createdAtSec = Math.floor(Date.now() / 1000),
}) {
  if (mode === 'production' && synthetic === true) {
    throw new Error('SYNTHETIC_MEMFILE_BLOCKED_ON_PRODUCTION_NOSTR');
  }
  if (!recordId || !recordSha256 || !contentSha256) {
    throw new Error('MEMFILE_RECEIPT_FIELDS_REQUIRED');
  }
  const pubkey = npubToHex(publisherNpub);
  const tags = [
    ['d', `memfile:${recordId}`],
    ['t', 'memfile-receipt'],
    ['schema', 'dreamnet.memfile.record.v2'],
    ['record_sha256', recordSha256],
    ['content_sha256', contentSha256],
    ['status', status],
    ['authority_granted', 'false'],
  ];
  if (parentRecordId) tags.push(['parent', `memfile:${parentRecordId}`]);
  if (synthetic) tags.push(['synthetic', 'true']);

  // Intentionally hash-only summary: NEVER embeds private tenant payload text
  const content = JSON.stringify({
    type: 'memfile_attestation',
    recordId,
    recordSha256,
    contentSha256,
    status,
    authorityGranted: false,
    privatePayloadRedacted: true,
  });

  const unsigned = { pubkey, created_at: createdAtSec, kind: 30078, tags, content };
  return {
    ...unsigned,
    id: computeNip01EventId(unsigned),
    sig: null, // Must be signed remotely via NIP-46 bunker or Verity-custodied signer
  };
}

/**
 * CROSS 2: Nostr x University P.O.E. (NIP-58 Badge Definition kind:30009 + Award kind:8 + Revocation kind:5)
 */
export function buildUniversityPoeBadgeEvents({
  issuerNpub,
  agentNpub,
  courseId,
  examReceiptSha256,
  independentGraderId,
  agentId,
  examVerified,
  createdAtSec = Math.floor(Date.now() / 1000),
}) {
  if (examVerified !== true) {
    throw new Error('UNIVERSITY_POE_UNVERIFIED_EXAM_BLOCKED');
  }
  if (!independentGraderId || independentGraderId === agentId) {
    throw new Error('UNIVERSITY_POE_SELF_GRADING_FORBIDDEN');
  }
  if (!courseId || !examReceiptSha256) {
    throw new Error('UNIVERSITY_POE_RECEIPT_REQUIRED');
  }

  const issuerHex = npubToHex(issuerNpub);
  const agentHex = npubToHex(agentNpub);
  const badgeD = `poe:${courseId}`;

  const definitionUnsigned = {
    pubkey: issuerHex,
    created_at: createdAtSec,
    kind: 30009,
    tags: [
      ['d', badgeD],
      ['name', `Proof of Education: ${courseId}`],
      ['description', 'Verified independent agent competency receipt (non-authority credential).'],
      ['authority_granted', 'false'],
    ],
    content: '',
  };

  const awardUnsigned = {
    pubkey: issuerHex,
    created_at: createdAtSec,
    kind: 8,
    tags: [
      ['a', `30009:${issuerHex}:${badgeD}`],
      ['p', agentHex],
      ['exam_receipt_sha256', examReceiptSha256],
      ['grader', independentGraderId],
      ['authority_granted', 'false'],
    ],
    content: '',
  };

  return {
    badgeDefinition: { ...definitionUnsigned, id: computeNip01EventId(definitionUnsigned), sig: null },
    badgeAward: { ...awardUnsigned, id: computeNip01EventId(awardUnsigned), sig: null },
  };
}

export function buildPoeRevocationEvent({ issuerNpub, awardEventId, reason, createdAtSec = Math.floor(Date.now() / 1000) }) {
  if (!awardEventId || !reason) throw new Error('REVOCATION_FIELDS_REQUIRED');
  const pubkey = npubToHex(issuerNpub);
  const unsigned = {
    pubkey,
    created_at: createdAtSec,
    kind: 5,
    tags: [['e', awardEventId], ['k', '8']],
    content: `P.O.E. badge revoked: ${reason}`,
  };
  return { ...unsigned, id: computeNip01EventId(unsigned), sig: null };
}

/**
 * CROSS 3: Cleon Triad (Brother Dusk) x NIP-46 Nostr Remote Bunker Signing
 * Requests a signature from a remote bunker without ever placing nsec on the executor/verifier host.
 */
export function buildCleonNip46SignRequest({
  bunkerPubkeyHex,
  cleonReceipt,
  executorId,
  verifierId,
  leaseExpiresAtIso,
  nowIso = new Date().toISOString(),
}) {
  if (!bunkerPubkeyHex || !/^[0-9a-f]{64}$/.test(bunkerPubkeyHex)) {
    throw new Error('INVALID_BUNKER_PUBKEY_HEX');
  }
  if (!verifierId || verifierId === executorId) {
    throw new Error('CLEON_BUNKER_SELF_SIGN_FORBIDDEN');
  }
  if (Date.parse(nowIso) >= Date.parse(leaseExpiresAtIso)) {
    throw new Error('CLEON_BUNKER_LEASE_EXPIRED');
  }
  if (!cleonReceipt?.receipt_id || !cleonReceipt?.diff_sha256 || cleonReceipt?.authorityGranted !== false) {
    throw new Error('CLEON_RECEIPT_INVALID_FOR_BUNKER');
  }

  const eventUnsigned = {
    pubkey: bunkerPubkeyHex,
    created_at: Math.floor(Date.parse(nowIso) / 1000),
    kind: 30078,
    tags: [
      ['d', `cleon:${cleonReceipt.receipt_id}`],
      ['t', 'cleon-triad-receipt'],
      ['diff_sha256', cleonReceipt.diff_sha256],
      ['contract_sha256', cleonReceipt.contract_sha256 || ''],
      ['verifier', verifierId],
      ['authority_granted', 'false'],
    ],
    content: canonicalJson({
      schema: 'dreamnet.cleon.bunker-attestation.v1',
      receipt_id: cleonReceipt.receipt_id,
      diff_sha256: cleonReceipt.diff_sha256,
      verdict: cleonReceipt.verdict,
      authorityGranted: false,
    }),
  };

  const eventId = computeNip01EventId(eventUnsigned);
  const requestId = `nip46_${sha256Hex(`${bunkerPubkeyHex}:${eventId}:${leaseExpiresAtIso}`).slice(0, 16)}`;

  return {
    nip46Rpc: {
      id: requestId,
      method: 'sign_event',
      params: [JSON.stringify({ ...eventUnsigned, id: eventId })],
    },
    expectedEventId: eventId,
    expectedBunkerPubkey: bunkerPubkeyHex,
    localNsecPresent: false,
    leaseExpiresAt: leaseExpiresAtIso,
  };
}

export function verifyCleonBunkerResponse(requestBundle, bunkerReply, { nowIso = new Date().toISOString() } = {}) {
  if (Date.parse(nowIso) > Date.parse(requestBundle.leaseExpiresAt)) {
    return { valid: false, reason: 'BUNKER_LEASE_EXPIRED' };
  }
  if (!bunkerReply || bunkerReply.id !== requestBundle.nip46Rpc.id) {
    return { valid: false, reason: 'NIP46_REQUEST_ID_MISMATCH' };
  }
  if (bunkerReply.error) {
    return { valid: false, reason: `BUNKER_REFUSED:${bunkerReply.error}` };
  }
  let signedEvent;
  try {
    signedEvent = typeof bunkerReply.result === 'string' ? JSON.parse(bunkerReply.result) : bunkerReply.result;
  } catch {
    return { valid: false, reason: 'INVALID_BUNKER_RESULT_JSON' };
  }
  if (signedEvent.pubkey !== requestBundle.expectedBunkerPubkey) {
    return { valid: false, reason: 'BUNKER_PUBKEY_MISMATCH' };
  }
  const recomputedId = computeNip01EventId(signedEvent);
  if (recomputedId !== requestBundle.expectedEventId || signedEvent.id !== requestBundle.expectedEventId) {
    return { valid: false, reason: 'BUNKER_EVENT_ID_TAMPERED' };
  }
  if (typeof signedEvent.sig !== 'string' || !/^[0-9a-f]{128}$/.test(signedEvent.sig)) {
    return { valid: false, reason: 'MISSING_OR_MALFORMED_SCHNORR_SIG' };
  }
  return { valid: true, reason: 'BUNKER_ENVELOPE_VERIFIED_AWAITING_RELAY_PUBLISH', eventId: signedEvent.id };
}

/**
 * CROSS 4: Nostr x Cannabis Omnichannel Guard + NIP-05 dreamnet.ink Manifest
 * - Blocks personal key reuse on brand lanes
 * - Enforces NIP-36 21+ content-warning on cannabis lane
 * - Rejects post-hemp-cliff hemp-THC product claims
 */
const BANNED_HEMP_THC_PATTERN = /\b(hemp[\s-]?thc|delta[\s-]?8|delta[\s-]?9\s+hemp|thca\s+hemp)\b/i;

export function buildOmnichannelNostrNote({
  brandKey,
  publisherNpub,
  personalOwnerNpub,
  text,
  channelTags = [],
  createdAtSec = Math.floor(Date.now() / 1000),
}) {
  if (personalOwnerNpub && publisherNpub === personalOwnerNpub) {
    throw new Error('BRAND_MUST_USE_DEDICATED_KEY_NOT_PERSONAL');
  }
  const expectedBrandNpub = BRAND_NPUBS[brandKey];
  if (!expectedBrandNpub || publisherNpub !== expectedBrandNpub) {
    throw new Error('UNREGISTERED_OR_MISMATCHED_BRAND_NPUB');
  }
  if (brandKey === 'palm_beach_cannabis_social' && BANNED_HEMP_THC_PATTERN.test(text)) {
    throw new Error('HEMP_THC_CLAIM_BLOCKED_POST_CLIFF');
  }

  const pubkey = npubToHex(publisherNpub);
  const tags = channelTags.map((t) => ['t', String(t).toLowerCase()]);
  if (brandKey === 'palm_beach_cannabis_social') {
    tags.push(['content-warning', '21+ adult cannabis community (educational/social only)']);
    tags.push(['age_gate', '21+']);
  }

  const unsigned = { pubkey, created_at: createdAtSec, kind: 1, tags, content: text };
  return {
    ...unsigned,
    id: computeNip01EventId(unsigned),
    sig: null,
    postizDedicatedKeyRequired: true,
    autoPublishPerformed: false,
  };
}

export function buildDreamnetNip05Manifest() {
  return {
    names: {
      veritybuilds: npubToHex(BRAND_NPUBS.verity_builds),
      palmbeachcannabis: npubToHex(BRAND_NPUBS.palm_beach_cannabis_social),
    },
    relays: {
      [npubToHex(BRAND_NPUBS.verity_builds)]: ['wss://relay.damus.io', 'wss://nos.lol', 'wss://relay.primal.net'],
      [npubToHex(BRAND_NPUBS.palm_beach_cannabis_social)]: ['wss://relay.damus.io', 'wss://nos.lol'],
    },
  };
}
