// Synthetic interoperability fixture generator. Run only in an isolated test directory.
// The recipient seed is deliberately public. No signing key is exported.
import { CipherSuite, Aes256Gcm, HkdfSha256 } from '@hpke/core';
import { XWing } from '@hpke/hybridkem-x-wing';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';

const profile = 'clearproof-experimental-hybrid-v1';
const kem = new XWing();
const suite = new CipherSuite({ kem, kdf: new HkdfSha256(), aead: new Aes256Gcm() });
const seed = Uint8Array.from({length: 32}, (_, i) => i);
const recipient = await kem.generateKeyPairDerand(seed);
const recipientPublic = Buffer.from(await kem.serializePublicKey(recipient.publicKey));
const ed = generateKeyPairSync('ed25519');
const pq = generateKeyPairSync('ml-dsa-65');
const raw = (pair, length) => pair.publicKey.export({type: 'spki', format: 'der'}).subarray(-length);
const signer = Buffer.concat([raw(ed, 32), raw(pq, 1952)]);
const digest = bytes => createHash('sha384').update(bytes).digest('hex');
// Keys are already in canonical ASCII order.
const binding = {
  context_digest: 'b'.repeat(64), proof_digest: 'c'.repeat(64), recipient_did: 'did:web:recipient.example',
  tenant_id: 'synthetic', transfer_digest: 'a'.repeat(64),
};
const info = Buffer.from(JSON.stringify({binding, profile, recipient: digest(recipientPublic), signer: digest(signer)}));
const plaintext = 'Clearproof synthetic interoperability check';
const sender = await suite.createSenderContext({recipientPublicKey: recipient.publicKey, info});
const ciphertext = Buffer.concat([Buffer.from(sender.enc), Buffer.from(await sender.seal(Buffer.from(plaintext)))]);
const prefix = Buffer.from(profile + '\0');
const length = Buffer.alloc(4);
length.writeUInt32BE(info.length);
const message = Buffer.concat([prefix, length, info, ciphertext]);
const packet = Buffer.concat([prefix, ciphertext, sign(null, message, ed.privateKey), sign(null, message, pq.privateKey)]);
console.log(JSON.stringify({ binding, plaintext, signer: signer.toString('base64'), packet: packet.toString('base64') }, null, 2));
