'use strict';

const { createHash } = require('crypto');

const {
  bufferSlice,
  readString,
  writeUInt32BE,
} = require('./utils.js');

/*
  The composite ML-DSA/Ed25519 signature scheme from
  draft-ietf-sshm-composite-sigs:

    §4.1.1.1  composite public key:
                byte[1312] mldsa_pk || byte[32] ed25519_pk
    §4.1.1.2  composite private key:
                byte[32] mldsa_seed || byte[32] ed25519_seed
    §4.1.3    SSH public key:
                string type, string composite_public_key
    §4.1.4    SSH private key:
                string type, string composite_public_key,
                string composite_private_key

  OpenSSH (ssh-mldsa-eddsa.c) serializes exactly those two strings, for both
  agent identities and `openssh-key-v1` files, so the key material is the same
  in either format.

  Creating or verifying a composite signature requires ML-DSA-44. Node's
  `crypto` module does not expose ML-DSA, so this module deliberately limits
  itself to key material handling and to the §4.2 message representative. It
  never signs or verifies anything.
*/

const MLDSA44_ED25519 = {
  name: 'ssh-mldsa44-ed25519',
  signatureLabel: 'COMPSIG-MLDSA44-Ed25519-SHA512',
  mldsaPublicKeyLen: 1312,
  classicalPublicKeyLen: 32,
  mldsaSeedLen: 32,
  classicalSeedLen: 32,
};

const ALGORITHMS = new Map([
  [MLDSA44_ED25519.name, MLDSA44_ED25519],
]);

const MESSAGE_REPRESENTATIVE_PREFIX =
  Buffer.from('CompositeAlgorithmSignatures2025');

function getAlgorithm(type) {
  return ALGORITHMS.get(type);
}

function publicKeyLen(algorithm) {
  return algorithm.mldsaPublicKeyLen + algorithm.classicalPublicKeyLen;
}

function privateKeyLen(algorithm) {
  return algorithm.mldsaSeedLen + algorithm.classicalSeedLen;
}

function generatePublicKeyBlob(algorithm, compositePublicKey) {
  const type = Buffer.from(algorithm.name);
  const blob = Buffer.allocUnsafe(
    4 + type.length + 4 + compositePublicKey.length
  );

  writeUInt32BE(blob, type.length, 0);
  blob.set(type, 4);

  writeUInt32BE(blob, compositePublicKey.length, 4 + type.length);
  blob.set(compositePublicKey, 4 + type.length + 4);

  return blob;
}

function readCompositePublicKey(algorithm, buf, pos) {
  const composite = readString(buf, pos);
  if (composite === undefined || composite.length !== publicKeyLen(algorithm))
    return new Error('Invalid composite public key');

  return {
    composite,
    mldsa: bufferSlice(composite, 0, algorithm.mldsaPublicKeyLen),
    classical: bufferSlice(composite, algorithm.mldsaPublicKeyLen,
                           composite.length),
  };
}

function readCompositePrivateKey(algorithm, buf, pos) {
  const composite = readString(buf, pos);
  if (composite === undefined || composite.length !== privateKeyLen(algorithm))
    return new Error('Invalid composite private key');

  return {
    composite,
    mldsaSeed: bufferSlice(composite, 0, algorithm.mldsaSeedLen),
    classicalSeed: bufferSlice(composite, algorithm.mldsaSeedLen,
                               composite.length),
  };
}

function readPublicKey(algorithm, buf) {
  return readCompositePublicKey(algorithm, buf, (buf._pos || 0));
}

function readPrivateKey(algorithm, buf) {
  return readCompositePrivateKey(algorithm, buf, (buf._pos || 0));
}

/*
  §4.2.2:  M' = Prefix || Label || len(ctx) || ctx || SHA512(M)

  `len(ctx)` is a single byte and, per §4.2.1, the context is always the empty
  string for SSH. This framing context is not the ML-DSA context: §4.2.2.1
  signs M' with ML-DSA using the algorithm label as the ML-DSA context.
*/
function messageRepresentative(algorithm, msg) {
  return Buffer.concat([
    MESSAGE_REPRESENTATIVE_PREFIX,
    Buffer.from(algorithm.signatureLabel),
    Buffer.from([0]),
    createHash('sha512').update(msg).digest(),
  ]);
}

module.exports = {
  generatePublicKeyBlob,
  getAlgorithm,
  messageRepresentative,
  readPrivateKey,
  readPublicKey,
};
