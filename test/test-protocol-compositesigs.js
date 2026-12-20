'use strict';

const assert = require('assert');
const {
  createHash,
  createPrivateKey,
  createPublicKey,
} = require('crypto');
const { readdirSync, readFileSync } = require('fs');

const {
  getAlgorithm,
  messageRepresentative,
} = require('../lib/protocol/compositeSigs.js');
const {
  isSupportedKeyType,
  parseDERKey,
  parseKey,
} = require('../lib/protocol/keyParser.js');
const { AgentProtocol } = require('../lib/agent.js');
const Server = require('../lib/server.js');

const FIXTURES = `${__dirname}/fixtures/keyParser`;
const TYPE = 'ssh-mldsa44-ed25519';
const PRIVATE_KEY = `${FIXTURES}/openssh_new_mldsa44_ed25519`;
const ENCRYPTED_KEY = `${FIXTURES}/openssh_new_mldsa44_ed25519_enc`;
const PUBLIC_KEY = `${PRIVATE_KEY}.pub`;
const MLDSA44_PUB_LEN = 1312;
const COMPOSITE_PUB_LEN = 1344;
const COMPOSITE_PRIV_LEN = 64;
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420',
                                         'hex');

function cursor(buf) {
  let pos = 0;
  return {
    u32() {
      const val = buf.readUInt32BE(pos);
      pos += 4;
      return val;
    },
    string() {
      const len = buf.readUInt32BE(pos);
      pos += 4;
      const val = buf.subarray(pos, pos + len);
      pos += len;
      return val;
    },
  };
}

function encodeString(val) {
  const buf = Buffer.allocUnsafe(4 + val.length);
  buf.writeUInt32BE(val.length, 0);
  val.copy(buf, 4);
  return buf;
}

/*
  Decodes `openssh-key-v1` here in the test, independently of the library, so
  that the field offsets the parser uses are actually cross-checked.
*/
function decodePrivateKey(text) {
  const der = Buffer.from(text.split(/\r?\n/)
                                .filter((line) => !line.startsWith('-----'))
                                .join(''),
                         'base64');
  assert.strictEqual(der.subarray(0, 15).toString('latin1'),
                     'openssh-key-v1\0');

  const outer = cursor(der.subarray(15));
  const cipherName = outer.string().toString();
  const kdfName = outer.string().toString();
  assert.strictEqual(cipherName, 'none');
  assert.strictEqual(kdfName, 'none');
  outer.string(); // kdf options
  assert.strictEqual(outer.u32(), 1); // number of keys
  const publicKeyBlob = outer.string();

  const sec = cursor(outer.string());
  sec.u32(); // checkint
  sec.u32(); // checkint
  const type = sec.string().toString();
  const compositePub = sec.string();
  const compositePriv = sec.string();
  const comment = sec.string().toString();

  return { type, comment, compositePub, compositePriv, publicKeyBlob };
}

function ed25519PublicKeyFromSeed(seed) {
  const key = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  return createPublicKey(key).export({ type: 'spki', format: 'der' })
                            .subarray(-32);
}

/*
  Test-local encoder that mirrors OpenSSH's
  ssh_mldsa44_ed25519_serialize_private(). It only exists to build the
  malformed inputs below; valid keys always come from the fixture files.
*/
function buildPrivateKey(pub, priv, options) {
  const opts = options || {};
  const outerPub = opts.outerPub || pub;
  const check = Buffer.from([0, 0, 0, 1]);
  const body = Buffer.concat([
    check,
    check,
    encodeString(Buffer.from(TYPE)),
    encodeString(pub),
    encodeString(priv),
    encodeString(Buffer.from('synthetic')),
  ]);
  const padLen = 8 - (body.length % 8);
  const padding = Buffer.allocUnsafe(padLen);
  for (let i = 0; i < padLen; ++i)
    padding[i] = i + 1;

  const publicKeyBlob = Buffer.concat([
    encodeString(Buffer.from(TYPE)),
    encodeString(outerPub),
  ]);
  const der = Buffer.concat([
    Buffer.from('openssh-key-v1\0', 'latin1'),
    encodeString(Buffer.from('none')),
    encodeString(Buffer.from('none')),
    encodeString(Buffer.alloc(0)),
    Buffer.from([0, 0, 0, 1]),
    encodeString(publicKeyBlob),
    encodeString(Buffer.concat([body, padding])),
  ]);
  const b64 = der.toString('base64').replace(/(.{64})/g, '$1\n');
  return '-----BEGIN OPENSSH PRIVATE KEY-----\n'
       + (b64.endsWith('\n') ? b64 : `${b64}\n`)
       + '-----END OPENSSH PRIVATE KEY-----';
}

const fixtureText = readFileSync(PRIVATE_KEY, 'utf8');
const decoded = decodePrivateKey(fixtureText);

{
  console.log('[1] fixture key material is internally consistent');
  assert.strictEqual(decoded.type, TYPE);
  assert.strictEqual(decoded.compositePub.length, COMPOSITE_PUB_LEN);
  assert.strictEqual(decoded.compositePriv.length, COMPOSITE_PRIV_LEN);

  // The Ed25519 half of the composite public key must be the public key of the
  // Ed25519 seed in the composite private key. This is what catches a wrong
  // field order or offset; ML-DSA cannot be checked without a backend.
  const edPub = decoded.compositePub.subarray(MLDSA44_PUB_LEN);
  assert.deepStrictEqual(edPub,
                         ed25519PublicKeyFromSeed(
                           decoded.compositePriv.subarray(32)
                         ));
}

{
  console.log('[2] parse results match the fixture, for every entry point');
  const fromFile = parseKey(readFileSync(PRIVATE_KEY));
  assert(!(fromFile instanceof Error), `${fromFile.stack}`);
  assert.strictEqual(fromFile.type, TYPE);
  assert.strictEqual(fromFile.comment, decoded.comment);
  assert(fromFile.isPrivateKey());
  assert(!fromFile.canSign());
  assert.strictEqual(fromFile.getPrivatePEM(), null);
  assert.strictEqual(fromFile.getPublicPEM(), null);

  // Key blob as used on the wire, by agents, and by `hostVerifier()`
  const publicSSH = fromFile.getPublicSSH();
  assert.deepStrictEqual(publicSSH, decoded.publicKeyBlob);

  // Single-line `authorized_keys`-style format
  const fromLine = parseKey(readFileSync(PUBLIC_KEY));
  assert(!(fromLine instanceof Error), `${fromLine.stack}`);
  assert.strictEqual(fromLine.type, TYPE);
  assert.strictEqual(fromLine.comment, decoded.comment);
  assert(!fromLine.isPrivateKey());
  assert.strictEqual(fromLine.getPublicSSH().toString('base64'),
                     publicSSH.toString('base64'));

  // Binary format, as produced during host key exchange
  const fromBinary = parseKey(publicSSH);
  assert(!(fromBinary instanceof Error), `${fromBinary.stack}`);
  assert.strictEqual(fromBinary.getPublicSSH().toString('base64'),
                     publicSSH.toString('base64'));

  // Same, when the caller has already split off the key type
  const fromDer = parseDERKey(publicSSH.subarray(4 + TYPE.length), TYPE);
  assert(!(fromDer instanceof Error), `${fromDer.stack}`);
  assert.strictEqual(fromDer.type, TYPE);

  // Encrypted file, decrypted with the same code path as other key types
  const decrypted = parseKey(readFileSync(ENCRYPTED_KEY), 'password');
  assert(!(decrypted instanceof Error), `${decrypted.stack}`);
  assert.strictEqual(decrypted.type, TYPE);
  assert.deepStrictEqual(decrypted.getPublicSSH(), publicSSH);
  const noPassphrase = parseKey(readFileSync(ENCRYPTED_KEY));
  assert(noPassphrase instanceof Error);
  assert(/no passphrase/i.test(noPassphrase.message));
}

{
  console.log('[3] keys report their capabilities honestly');
  const priv = parseKey(readFileSync(PRIVATE_KEY));
  const pub = parseKey(readFileSync(PUBLIC_KEY));

  assert.strictEqual(priv.equals(fixtureText), true);
  assert.strictEqual(priv.equals(parseKey(fixtureText)), true);
  assert.strictEqual(pub.equals(parseKey(readFileSync(PUBLIC_KEY))), true);
  // As for every other key type, holding private material is part of being
  // the "same" key, so a public key never equals one with a private half
  assert.strictEqual(priv.equals(pub), false);
  assert.strictEqual(pub.equals(priv), false);

  const signResult = priv.sign(Buffer.from('x'));
  assert(signResult instanceof Error);
  assert(signResult.message.includes(TYPE));
  assert(/ML-DSA/.test(signResult.message));

  const verifyResult = pub.verify(Buffer.from('x'), Buffer.alloc(2484));
  assert(verifyResult instanceof Error);
  assert(verifyResult.message.includes(TYPE));

  // Parseable, but deliberately not advertised as a supported key type
  assert.strictEqual(isSupportedKeyType(TYPE), false);
}

{
  console.log('[4] message representative matches the draft');
  const algorithm = getAlgorithm(TYPE);
  const msg = Buffer.from('some exchange hash');
  const expected = Buffer.concat([
    Buffer.from('CompositeAlgorithmSignatures2025'),
    Buffer.from('COMPSIG-MLDSA44-Ed25519-SHA512'),
    Buffer.from([0]), // len(ctx); the context is always empty for SSH
    createHash('sha512').update(msg).digest(),
  ]);
  assert.deepStrictEqual(messageRepresentative(algorithm, msg), expected);
  assert.strictEqual(expected.length, 32 + 30 + 1 + 64);
}

{
  console.log('[5] malformed composite keys are rejected');

  // Public key: composite field is one byte short
  const badBlob = Buffer.concat([
    encodeString(Buffer.from(TYPE)),
    encodeString(decoded.compositePub.subarray(0, COMPOSITE_PUB_LEN - 1)),
  ]);
  const badLine = parseKey(`${TYPE} ${badBlob.toString('base64')}`);
  assert(badLine instanceof Error);
  assert.strictEqual(badLine.message, 'Malformed OpenSSH public key');
  // The binary entry point cannot distinguish "not this format" from bad data
  const badBinary = parseKey(badBlob);
  assert(badBinary instanceof Error);
  assert.strictEqual(badBinary.message, 'Unsupported key format');

  // Private key: seed half is one byte short
  const shortPriv = parseKey(buildPrivateKey(decoded.compositePub,
                                             decoded.compositePriv
                                               .subarray(0, COMPOSITE_PRIV_LEN
                                                            - 1)));
  assert(shortPriv instanceof Error);
  assert.strictEqual(shortPriv.message, 'Malformed OpenSSH private key');

  // Private key: the copy of the public key outside the private key data
  // disagrees with the one inside it
  const flipped = Buffer.from(decoded.compositePub);
  flipped[0] ^= 0xff;
  const mismatch = parseKey(buildPrivateKey(decoded.compositePub,
                                            decoded.compositePriv,
                                            { outerPub: flipped }));
  assert(mismatch instanceof Error);
  assert.strictEqual(mismatch.message, 'Malformed OpenSSH private key');

  // Control: the same builder, consistent, parses fine
  const control = parseKey(buildPrivateKey(decoded.compositePub,
                                           decoded.compositePriv));
  assert(!(control instanceof Error), `${control.stack}`);
  assert.strictEqual(control.equals(parseKey(readFileSync(PRIVATE_KEY))),
                     true);
}

{
  console.log('[6] unusable host keys fail fast, with a clear reason');
  assert.throws(
    () => new Server({ hostKeys: [readFileSync(PRIVATE_KEY)] }),
    (err) => {
      assert(err instanceof Error);
      assert(err.message.includes(TYPE));
      assert(/cannot sign with/.test(err.message));
      return true;
    }
  );
}

{
  console.log('[7] agent identity listings carry the key unchanged');

  // `getPublicSSH()` has to be exactly what an agent needs to answer
  // SSH_AGENTC_SIGN_REQUEST, and the key must survive the identity list
  const pubKey = parseKey(readFileSync(PUBLIC_KEY));
  const expectedBlob = pubKey.getPublicSSH();

  const client = new AgentProtocol(true);
  const server = new AgentProtocol(false);
  server.on('identities', (req) => {
    server.getIdentitiesReply(req, [{ pubKey }]);
  });
  client.pipe(server).pipe(client);

  const watchdog = setTimeout(() => {
    console.error('Agent identity round-trip never completed');
    process.exit(1);
  }, 5000);

  client.getIdentities((err, keys) => {
    clearTimeout(watchdog);
    assert.ifError(err);
    assert.strictEqual(keys.length, 1);
    assert.strictEqual(keys[0].type, TYPE);
    assert.strictEqual(keys[0].comment, decoded.comment);
    assert.deepStrictEqual(keys[0].getPublicSSH(), expectedBlob);
    assert.strictEqual(keys[0].equals(pubKey), true);

    console.log('[8] every key class reports its capability');
    testCapabilityAcrossFixtureTypes();

    console.log('All composite key tests passed');
  });
}

/*
  `canSign()` is on `BaseKey`, so every object `parseKey()` returns has it.
  Parse every committed fixture to keep that true, and to catch a new key class
  that forgets to inherit `BaseKey`.
*/
function testCapabilityAcrossFixtureTypes() {
  const names = readdirSync(FIXTURES)
                      .filter((name) => !name.endsWith('.result'));
  let checked = 0;
  for (const name of names) {
    const isEncrypted = /_enc/.test(name);
    const key = parseKey(readFileSync(`${FIXTURES}/${name}`),
                         isEncrypted ? 'password' : undefined);
    const keys = Array.isArray(key) ? key : [key];
    for (const curKey of keys) {
      if (!curKey || curKey instanceof Error)
        continue;
      assert.strictEqual(typeof curKey.canSign, 'function',
                         `${name} (${curKey.type}) has no canSign()`);
      assert.strictEqual(typeof curKey.isPrivateKey, 'function');
      assert.strictEqual(typeof curKey.sign, 'function');
      ++checked;
    }
  }
  assert(checked >= 10,
         `expected many fixture types, only exercised ${checked}`);
}
