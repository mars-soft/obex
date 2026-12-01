import test from "node:test";
import assert from "node:assert/strict";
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

test("SigningKeyring hot-swaps HS256 -> EdDSA -> ES256 and enforces allowedAlgs", () => {
  const s1 = generateSigningKey("HS256");
  const s2 = generateSigningKey("EdDSA");
  const s3 = generateSigningKey("ES256");

  const kr = new SigningKeyring({
    active: "s1",
    allowedAlgs: ["HS256", "EdDSA", "ES256"],
    keys: { s1, s2, s3 },
  });
  const tHS = kr.sign('{"role":"admin"}');

  kr.active = "s2";
  const tEd = kr.sign('{"role":"admin"}');

  kr.active = "s3";
  const tES = kr.sign('{"role":"admin"}');

  assert.equal(kr.verify(tHS).alg, "HS256");
  assert.equal(kr.verify(tEd).alg, "EdDSA");
  assert.equal(kr.verify(tES).alg, "ES256");

  kr.allowedAlgs = ["EdDSA", "ES256"];
  assert.throws(() => kr.verify(tHS), /disallowed by policy/);
});
