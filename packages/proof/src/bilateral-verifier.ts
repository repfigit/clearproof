/** Pure-TypeScript offline verifiers for signed HTTP TRP-v3 bilateral messages. */
import { canonicalBytes, recordDigest } from './canonical.js';
import {
  HEX32_RE,
  type OfflineVerificationResult,
  derivedKeyId,
  isNonNegativeSafeInt,
  isPlainObject,
  verifyEd25519Hex,
} from './verifier-primitives.js';

export interface BilateralRequestVerifyOptions {
  expectedSenderDid?: string;
  expectedRecipientDid?: string;
  now?: number;
}

export interface BilateralResponseVerifyOptions {
  expectedRequestId?: string;
  expectedReceiptId?: string;
  expectedResponderDid?: string;
  now?: number;
}

/** Derive the canonical 64-hex TRP-v3 bilateral peer key ID from a raw 32-byte Ed25519 public key (hex). */
export function bilateralKeyId(publicKeyHex: string): string {
  return derivedKeyId('clearproof/bilateral-peer-key/v1', publicKeyHex);
}

/** Verify a signed HTTP TRP-v3 bilateral request offline against the sender VASP's Ed25519 public key. */
export function verifyBilateralRequestOffline(
  request: unknown,
  senderPublicKeyHex: string,
  options: BilateralRequestVerifyOptions = {},
): OfflineVerificationResult {
  if (!isPlainObject(request) || request.schema_version !== 'clearproof-trp-pilot-request-v3') {
    return { valid: false, reasons: ['invalid_schema'] };
  }
  if (
    request.profile !== 'clearproof-trp-pilot-v3' ||
    request.trp_version !== '3.1.0' ||
    typeof request.request_id !== 'string' ||
    typeof request.sender_did !== 'string' ||
    typeof request.recipient_did !== 'string' ||
    !isNonNegativeSafeInt(request.sent_at) ||
    typeof request.key_id !== 'string' ||
    !isPlainObject(request.payload) ||
    typeof request.signature !== 'string'
  ) {
    return { valid: false, reasons: ['malformed_request'] };
  }

  const reasons: string[] = [];
  if (recordDigest('clearproof/trp-pilot-payload/v3', request.payload) !== request.request_id) {
    reasons.push('payload_digest_mismatch');
  }
  if (!HEX32_RE.test(senderPublicKeyHex) || request.key_id !== bilateralKeyId(senderPublicKeyHex)) {
    reasons.push('key_id_mismatch');
  } else {
    const unsigned = {
      schema_version: request.schema_version,
      profile: request.profile,
      trp_version: request.trp_version,
      request_id: request.request_id,
      sender_did: request.sender_did,
      recipient_did: request.recipient_did,
      sent_at: request.sent_at,
      key_id: request.key_id,
      payload: request.payload,
    };
    const msg = Buffer.concat([Buffer.from('clearproof/trp-pilot-request/v3\0', 'ascii'), canonicalBytes(unsigned)]);
    if (!verifyEd25519Hex(senderPublicKeyHex, msg, request.signature)) reasons.push('invalid_signature');
  }

  if (options.expectedSenderDid !== undefined && request.sender_did !== options.expectedSenderDid) {
    reasons.push('sender_did_mismatch');
  }
  if (options.expectedRecipientDid !== undefined && request.recipient_did !== options.expectedRecipientDid) {
    reasons.push('recipient_did_mismatch');
  }
  if (options.now !== undefined && !isNonNegativeSafeInt(options.now)) {
    reasons.push('invalid_now');
  } else if (options.now !== undefined && request.sent_at > options.now) {
    reasons.push('sent_in_future');
  }
  return { valid: reasons.length === 0, reasons };
}

/** Verify a signed HTTP TRP-v3 bilateral response offline against the responder VASP's Ed25519 public key. */
export function verifyBilateralResponseOffline(
  response: unknown,
  responderPublicKeyHex: string,
  options: BilateralResponseVerifyOptions = {},
): OfflineVerificationResult {
  if (!isPlainObject(response) || response.schema_version !== 'clearproof-trp-pilot-response-v3') {
    return { valid: false, reasons: ['invalid_schema'] };
  }
  if (
    response.profile !== 'clearproof-trp-pilot-v3' ||
    response.trp_version !== '3.1.0' ||
    typeof response.request_id !== 'string' ||
    typeof response.receipt_id !== 'string' ||
    typeof response.responder_did !== 'string' ||
    typeof response.sender_did !== 'string' ||
    !isNonNegativeSafeInt(response.responded_at) ||
    typeof response.key_id !== 'string' ||
    typeof response.outcome !== 'string' ||
    typeof response.reason !== 'string' ||
    typeof response.signature !== 'string'
  ) {
    return { valid: false, reasons: ['malformed_response'] };
  }

  const reasons: string[] = [];
  if (!HEX32_RE.test(responderPublicKeyHex) || response.key_id !== bilateralKeyId(responderPublicKeyHex)) {
    reasons.push('key_id_mismatch');
  } else {
    const unsigned = {
      schema_version: response.schema_version,
      profile: response.profile,
      trp_version: response.trp_version,
      request_id: response.request_id,
      receipt_id: response.receipt_id,
      responder_did: response.responder_did,
      sender_did: response.sender_did,
      responded_at: response.responded_at,
      key_id: response.key_id,
      outcome: response.outcome,
      reason: response.reason,
    };
    const msg = Buffer.concat([Buffer.from('clearproof/trp-pilot-response/v3\0', 'ascii'), canonicalBytes(unsigned)]);
    if (!verifyEd25519Hex(responderPublicKeyHex, msg, response.signature)) reasons.push('invalid_signature');
  }

  if (options.expectedRequestId !== undefined && response.request_id !== options.expectedRequestId) {
    reasons.push('request_id_mismatch');
  }
  if (options.expectedReceiptId !== undefined && response.receipt_id !== options.expectedReceiptId) {
    reasons.push('receipt_id_mismatch');
  }
  if (options.expectedResponderDid !== undefined && response.responder_did !== options.expectedResponderDid) {
    reasons.push('responder_did_mismatch');
  }
  if (options.now !== undefined && !isNonNegativeSafeInt(options.now)) {
    reasons.push('invalid_now');
  } else if (options.now !== undefined && response.responded_at > options.now) {
    reasons.push('responded_in_future');
  }
  return { valid: reasons.length === 0, reasons };
}
