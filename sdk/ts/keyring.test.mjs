import test from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { AEADKeyring, SigningKeyring, generateAEADKey, generateSigningKey } from "./keyring.mjs";

test("AEADKeyring seals, rotates, and rejects tampered AAD", () => {
  const k1 = generateAEADKey("aes-256-gcm");
  const k2 = generateAEADKey("aes-256-gcm");
  const kr = new AEADKeyring({ active: "k1", keys: { k1 } });

  const env1 = kr.seal("hello-obex", "tenant:1");
  const kr2 = new AEADKeyring({ active: "k2", keys: { k1, k2 } });

  const r1 = kr2.open(env1, "tenant:1");
  assert.equal(r1.plaintext.toString("utf8"), "hello-obex");
  assert.equal(r1.keyId, "k1");

  const env2 = kr2.seal("rotated-secret", "tenant:1");
  const r2 = kr2.open(env2, "tenant:1");
  assert.equal(r2.plaintext.toString("utf8"), "rotated-secret");
  assert.equal(r2.keyId, "k2");

  assert.throws(() => kr2.open(env2, "wrong-tenant"));
});

test("SigningKeyring defaults to HS256, hot-swaps HS256 -> EdDSA -> ES384, and rejects ES256", () => {
  assert.throws(() => generateSigningKey("ES256"), /unsupported signing algorithm/);

  const s1 = generateSigningKey();
  assert.equal(s1.alg, "HS256");
  const s2 = generateSigningKey("EdDSA");
  const s3 = generateSigningKey("ES384");

  const kr = new SigningKeyring({
    active: "s1",
    allowedAlgs: ["HS256", "EdDSA", "ES384"],
    keys: { s1, s2, s3 },
  });
  const tHS = kr.sign('{"role":"admin"}');

  kr.active = "s2";
  const tEd = kr.sign('{"role":"admin"}');

  kr.active = "s3";
  const tES = kr.sign('{"role":"admin"}');

  assert.equal(kr.verify(tHS).alg, "HS256");
  assert.equal(kr.verify(tEd).alg, "EdDSA");
  assert.equal(kr.verify(tES).alg, "ES384");

  kr.allowedAlgs = ["HS256"];
  assert.throws(() => kr.verify(tES), /disallowed by policy/);
});

test("SigningKeyring supports ML-DSA-65 generate, sign, verify, tamper, and policy", () => {
  const ed = generateSigningKey("EdDSA");
  const pq1 = generateSigningKey("ML-DSA-65");
  const pq2 = generateSigningKey("ML-DSA-65");
  assert.equal(pq1.alg, "ML-DSA-65");
  assert.ok(pq1.privatePem.includes("BEGIN PRIVATE KEY"));
  assert.ok(pq1.publicPem.includes("BEGIN PUBLIC KEY"));

  const kr = new SigningKeyring({
    active: "ed1",
    keys: { ed1: ed, pq1 },
  });
  const tokEd = kr.sign('{"role":"legacy"}');

  kr.active = "pq1";
  const tokPQ = kr.sign('{"role":"pqc"}');
  const res = kr.verify(tokPQ);
  assert.equal(res.alg, "ML-DSA-65");
  assert.equal(res.keyId, "pq1");
  assert.equal(res.payload.toString("utf8"), '{"role":"pqc"}');

  const parts = tokPQ.split(".");
  assert.equal(Buffer.from(parts[2], "base64url").length, 3309);

  const tamperedPayload = `${parts[0]}.${Buffer.from('{"role":"admin"}').toString("base64url")}.${parts[2]}`;
  assert.throws(() => kr.verify(tamperedPayload), /invalid signature/);

  const sigBuf = Buffer.from(parts[2], "base64url");
  sigBuf[0] ^= 0xff;
  const tamperedSig = `${parts[0]}.${parts[1]}.${sigBuf.toString("base64url")}`;
  assert.throws(() => kr.verify(tamperedSig), /invalid signature/);

  const wrongKr = new SigningKeyring({ active: "pq1", keys: { pq1: pq2 } });
  assert.throws(() => wrongKr.verify(tokPQ), /invalid signature/);

  kr.allowedAlgs = ["ML-DSA-65"];
  assert.throws(() => kr.verify(tokEd), /disallowed by policy/);
  assert.equal(kr.verify(tokPQ).alg, "ML-DSA-65");
});

function forgeRawToken(alg, kid, payload, signFn) {
  const hdr = Buffer.from(JSON.stringify({ alg, kid, typ: "obex+tok" })).toString("base64url");
  const body = Buffer.from(payload, "utf8").toString("base64url");
  const input = Buffer.from(`${hdr}.${body}`, "utf8");
  const sig = signFn(input);
  return `${hdr}.${body}.${sig.toString("base64url")}`;
}

test("SigningKeyring rejects algorithm and key-type confusion on sign and verify", () => {
  const ed = generateSigningKey("EdDSA");
  const mldsa65 = generateSigningKey("ML-DSA-65");
  const mldsa44Pair = generateKeyPairSync("ml-dsa-44");
  const mldsa44 = {
    privatePem: mldsa44Pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: mldsa44Pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
  const p256Pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const p256 = {
    privatePem: p256Pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: p256Pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
  };

  const cases = [
    {
      alg: "ML-DSA-65",
      entry: { alg: "ML-DSA-65", privatePem: ed.privatePem, publicPem: ed.publicPem },
      signFn: (input) => cryptoSign(null, input, createPrivateKey(ed.privatePem)),
      pattern: /key type mismatch for ML-DSA-65/,
    },
    {
      alg: "ML-DSA-65",
      entry: { alg: "ML-DSA-65", privatePem: mldsa44.privatePem, publicPem: mldsa44.publicPem },
      signFn: (input) => cryptoSign(null, input, createPrivateKey(mldsa44.privatePem)),
      pattern: /key type mismatch for ML-DSA-65/,
    },
    {
      alg: "EdDSA",
      entry: { alg: "EdDSA", privatePem: mldsa65.privatePem, publicPem: mldsa65.publicPem },
      signFn: (input) => cryptoSign(null, input, createPrivateKey(mldsa65.privatePem)),
      pattern: /key type mismatch for EdDSA/,
    },
    {
      alg: "ES384",
      entry: { alg: "ES384", privatePem: p256.privatePem, publicPem: p256.publicPem },
      signFn: (input) => cryptoSign("sha384", input, { key: createPrivateKey(p256.privatePem), dsaEncoding: "ieee-p1363" }),
      pattern: /key type mismatch for ES384/,
    },
  ];

  for (const tc of cases) {
    const kr = new SigningKeyring({
      active: "k1",
      keys: { k1: tc.entry },
    });
    assert.throws(() => kr.sign('{"sub":"confused"}'), tc.pattern);
    const forged = forgeRawToken(tc.alg, "k1", '{"sub":"confused"}', tc.signFn);
    assert.throws(() => kr.verify(forged), tc.pattern);
  }
});

test("SDK supports chacha20-poly1305, enforces retireAfter, and blocks prototype/colon kids and malformed headers", () => {
  const chachaKey = generateAEADKey("chacha20-poly1305");
  const gcmKey = generateAEADKey("aes-256-gcm");
  assert.throws(() => new AEADKeyring({ active: "bad:kid", keys: { "bad:kid": gcmKey } }), /invalid key id/);

  const aead = new AEADKeyring({
    active: "c1",
    keys: {
      c1: chachaKey,
      retired: { ...gcmKey, retireAfter: "2020-01-01T00:00:00Z" },
    },
  });
  const sealed = aead.seal("chacha-secret", "aad-ctx");
  const opened = aead.open(sealed, "aad-ctx");
  assert.equal(opened.alg, "chacha20-poly1305");
  assert.equal(opened.plaintext.toString("utf8"), "chacha-secret");
  assert.throws(() => aead.open("v1:aes-256-gcm:toString:AAAAAAAAAAAAAAAA:AAAA:AAAAAAAAAAAAAAAAAAAAAA"), /unknown key id/);

  const oldGcmEnv = new AEADKeyring({ active: "retired", keys: { retired: gcmKey } }).seal("old", "aad");
  assert.throws(() => aead.open(oldGcmEnv, "aad"), /key has retired/);

  const sActive = generateSigningKey("HS256");
  const sOld = generateSigningKey("HS256");
  const oldTok = new SigningKeyring({ active: "s-old", keys: { "s-old": sOld } }).sign('{"sub":"old"}');
  const signKr = new SigningKeyring({
    active: "s-active",
    keys: {
      "s-active": sActive,
      "s-old": { ...sOld, retireAfter: "2020-01-01T00:00:00Z" },
    },
  });
  assert.throws(() => signKr.verify(oldTok), /key has retired/);
  assert.throws(
    () => signKr.verify(`${Buffer.from("null").toString("base64url")}.e30.abc`),
    /invalid signed token/
  );
  assert.throws(
    () => signKr.verify(`${Buffer.from(JSON.stringify({ alg: "HS256", kid: "constructor" })).toString("base64url")}.e30.abc`),
    /unknown key id/
  );
});
