// Run from the repository root with the isolated HPKE-JS dependencies in the research brief.
// Only synthetic data and public keys cross the process boundary.
import { CipherSuite, Aes256Gcm, HkdfSha256 } from '@hpke/core';
import { XWing } from '@hpke/hybridkem-x-wing';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';

const kem = new XWing();
const suite = new CipherSuite({ kem, kdf: new HkdfSha256(), aead: new Aes256Gcm() });
const recipient = await kem.generateKeyPair();
const publicKey = Buffer.from(await kem.serializePublicKey(recipient.publicKey));
const profile = 'clearproof-experimental-hybrid-v1';
const prefix = Buffer.from(profile + '\0');
const binding = {
  context_digest: 'b'.repeat(64), proof_digest: 'c'.repeat(64), recipient_did: 'did:web:recipient.example',
  tenant_id: 'synthetic', transfer_digest: 'a'.repeat(64),
};
const sender = `
import json, sys
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from src.crypto.hybrid import Binding, Signer, seal

recipient = bytes.fromhex(sys.argv[1])
binding = Binding.model_validate_json(sys.argv[2])
signer = Signer.generate()
keys = [key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
        for key in (signer.ed, signer.pq)]
packets = [seal(b"x" * size, recipient_public=recipient, signer=signer, binding=binding).hex()
           for size in (1, 1024, 32768)]
print(json.dumps([keys, packets]))
`;
const [keys, packets] = JSON.parse(execFileSync('.venv/bin/python',
  ['-c', sender, publicKey.toString('hex'), JSON.stringify(binding)], {encoding: 'utf8'}));
const [ed, pq] = keys.map(key => createPublicKey(key));
const raw = (key, length) => key.export({type: 'spki', format: 'der'}).subarray(-length);
const digest = bytes => createHash('sha384').update(bytes).digest('hex');
const info = Buffer.from(JSON.stringify({
  binding, profile, recipient: digest(publicKey), signer: digest(Buffer.concat([raw(ed, 32), raw(pq, 1952)])),
}));
const length = Buffer.alloc(4);
length.writeUInt32BE(info.length);
assert.equal(packets.length, 3);
for (const [index, size] of [1, 1024, 32768].entries()) {
  const packet = Buffer.from(packets[index], 'hex');
  assert.deepEqual(packet.subarray(0, prefix.length), prefix);
  const ciphertext = packet.subarray(prefix.length, -3373);
  const message = Buffer.concat([prefix, length, info, ciphertext]);
  assert(verify(null, message, ed, packet.subarray(-3373, -3309)));
  assert(verify(null, message, pq, packet.subarray(-3309)));
  const receiver = await suite.createRecipientContext({
    recipientKey: recipient.privateKey, enc: ciphertext.subarray(0, 1120), info,
  });
  assert.deepEqual(Buffer.from(await receiver.open(ciphertext.subarray(1120))), Buffer.alloc(size, 'x'));
  const encoded = packet.toString('base64');
  console.log({size, bytes: packet.length, base64: encoded.length, chunks: Math.ceil(encoded.length / 2048)});
}
