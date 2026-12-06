import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from "node:crypto";

const ENVELOPE_VER = "v1";
const GCM_NONCE_BYTES = 12;
const GCM_TAG_BYTES = 16;
const B64U_RE = /^[A-Za-z0-9_-]+$/;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

function validateKeyId(kid) {
  if (typeof kid !== "string" || kid.length === 0 || kid.length > 128 || /[:\x00-\x20\x7f]/.test(kid)) {
    throw new Error(`obex: invalid key id: ${String(kid)}`);
  }
}

function decodeBase64Url(str, label) {
  if (typeof str !== "string" || str.length === 0 || !B64U_RE.test(str)) {
    throw new Error(`obex: invalid ${label}`);
  }
  return Buffer.from(str, "base64url");
}

function isEntryRetired(kid, active, retireAfter) {
  if (kid === active || !retireAfter) return false;
  const trimmed = String(retireAfter).trim();
  if (!trimmed) return false;
  if (!RFC3339_RE.test(trimmed)) return true;
  const ts = Date.parse(trimmed);
  if (Number.isNaN(ts)) return true;
  return Date.now() >= ts;
}

export function generateAEADKey(alg = "aes-256-gcm") {
  if (alg !== "aes-256-gcm" && alg !== "chacha20-poly1305") {
    throw new Error(`obex: unsupported algorithm: ${alg}`);
  }
  return { alg, key: randomBytes(32).toString("base64url") };
}

export function generateSigningKey(alg = "HS256") {
  if (alg === "HS256") {
    return { alg, secret: randomBytes(32).toString("base64url") };
  }
  if (alg === "HS384") {
    return { alg, secret: randomBytes(48).toString("base64url") };
  }
  if (alg === "HS512") {
    return { alg, secret: randomBytes(64).toString("base64url") };
  }
  if (alg === "EdDSA") {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    return {
      alg,
      privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    };
  }
  if (alg === "ES384") {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-384" });
    return {
      alg,
      privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    };
  }
  if (alg === "ML-DSA-65") {
    const { privateKey, publicKey } = generateKeyPairSync("ml-dsa-65");
    return {
      alg,
      privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    };
  }
  throw new Error(`obex: unsupported signing algorithm: ${alg}`);
}

export class AEADKeyring {
  constructor(spec) {
    this.active = spec.active;
    this.allowedAlgs = spec.allowedAlgs ?? ["aes-256-gcm", "chacha20-poly1305"];
    this.keys = Object.assign(Object.create(null), spec.keys);
    validateKeyId(this.active);
    if (!Object.hasOwn(this.keys, this.active) || !this.keys[this.active]) {
      throw new Error("obex: keyring missing active key");
    }
    for (const kid of Object.keys(this.keys)) {
      validateKeyId(kid);
    }
  }

  static fromJSON(raw) {
    return new AEADKeyring(typeof raw === "string" ? JSON.parse(raw) : raw);
  }

  seal(plaintext, aad = "") {
    validateKeyId(this.active);
    const entry = Object.hasOwn(this.keys, this.active) ? this.keys[this.active] : undefined;
    if (!entry) throw new Error(`obex: unknown key id: ${this.active}`);
    if ((entry.alg !== "aes-256-gcm" && entry.alg !== "chacha20-poly1305") || !this.allowedAlgs.includes(entry.alg)) {
      throw new Error(`obex: algorithm disallowed by policy: ${entry.alg}`);
    }
    const rawKey = decodeBase64Url(entry.key, "32-byte key");
    if (rawKey.length !== 32) throw new Error("obex: invalid 32-byte key");
    const nonce = randomBytes(GCM_NONCE_BYTES);
    const ptBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext, "utf8");
    const aadBuf = aad ? (Buffer.isBuffer(aad) ? aad : Buffer.from(aad, "utf8")) : null;
    let ct;
    let tag;
    if (entry.alg === "chacha20-poly1305") {
      const cipher = createCipheriv("chacha20-poly1305", rawKey, nonce, { authTagLength: GCM_TAG_BYTES });
      if (aadBuf) cipher.setAAD(aadBuf, { plaintextLength: ptBuf.length });
      ct = Buffer.concat([cipher.update(ptBuf), cipher.final()]);
      tag = cipher.getAuthTag();
    } else {
      const cipher = createCipheriv("aes-256-gcm", rawKey, nonce);
      if (aadBuf) cipher.setAAD(aadBuf);
      ct = Buffer.concat([cipher.update(ptBuf), cipher.final()]);
      tag = cipher.getAuthTag();
    }
    return [
      ENVELOPE_VER,
      entry.alg,
      this.active,
      nonce.toString("base64url"),
      ct.toString("base64url"),
      tag.toString("base64url"),
    ].join(":");
  }

  open(envelope, aad = "") {
    if (typeof envelope !== "string") throw new Error("obex: invalid aead envelope");
    const parts = envelope.split(":");
    if (parts.length !== 6 || parts[0] !== ENVELOPE_VER) {
      throw new Error("obex: invalid aead envelope");
    }
    const [, alg, kid, nonceB64, ctB64, tagB64] = parts;
    if ((alg !== "aes-256-gcm" && alg !== "chacha20-poly1305") || !this.allowedAlgs.includes(alg)) {
      throw new Error(`obex: algorithm disallowed by policy: ${alg}`);
    }
    const entry = Object.hasOwn(this.keys, kid) ? this.keys[kid] : undefined;
    if (!entry) throw new Error(`obex: unknown key id: ${kid}`);
    if (entry.alg !== alg) throw new Error("obex: envelope algorithm mismatch");
    if (isEntryRetired(kid, this.active, entry.retireAfter)) {
      throw new Error(`obex: key has retired: ${kid}`);
    }

    const rawKey = decodeBase64Url(entry.key, "32-byte key");
    if (rawKey.length !== 32) throw new Error("obex: invalid 32-byte key");
    const nonce = decodeBase64Url(nonceB64, "nonce");
    const ct = ctB64 === "" ? Buffer.alloc(0) : decodeBase64Url(ctB64, "ciphertext");
    const tag = decodeBase64Url(tagB64, "tag");
    if (nonce.length !== GCM_NONCE_BYTES || tag.length !== GCM_TAG_BYTES) {
      throw new Error("obex: malformed nonce or tag");
    }
    const aadBuf = aad ? (Buffer.isBuffer(aad) ? aad : Buffer.from(aad, "utf8")) : null;
    let plaintext;
    if (alg === "chacha20-poly1305") {
      const decipher = createDecipheriv("chacha20-poly1305", rawKey, nonce, { authTagLength: GCM_TAG_BYTES });
      if (aadBuf) decipher.setAAD(aadBuf, { plaintextLength: ct.length });
      decipher.setAuthTag(tag);
      plaintext = Buffer.concat([decipher.update(ct), decipher.final()]);
    } else {
      const decipher = createDecipheriv("aes-256-gcm", rawKey, nonce);
      if (aadBuf) decipher.setAAD(aadBuf);
      decipher.setAuthTag(tag);
      plaintext = Buffer.concat([decipher.update(ct), decipher.final()]);
    }
    return { plaintext, keyId: kid, alg };
  }
}

export class SigningKeyring {
  constructor(spec) {
    this.active = spec.active;
    this.allowedAlgs = spec.allowedAlgs ?? ["HS256", "HS384", "HS512", "EdDSA", "ES384", "ML-DSA-65"];
    this.keys = Object.assign(Object.create(null), spec.keys);
    validateKeyId(this.active);
    if (!Object.hasOwn(this.keys, this.active) || !this.keys[this.active]) {
      throw new Error("obex: signing keyring missing active key");
    }
    for (const kid of Object.keys(this.keys)) {
      validateKeyId(kid);
    }
  }

  static fromJSON(raw) {
    return new SigningKeyring(typeof raw === "string" ? JSON.parse(raw) : raw);
  }

  sign(payload) {
    validateKeyId(this.active);
    const entry = Object.hasOwn(this.keys, this.active) ? this.keys[this.active] : undefined;
    if (!entry) throw new Error(`obex: unknown key id: ${this.active}`);
    if (!this.allowedAlgs.includes(entry.alg)) {
      throw new Error(`obex: algorithm disallowed by policy: ${entry.alg}`);
    }
    const hdr = Buffer.from(JSON.stringify({ alg: entry.alg, kid: this.active, typ: "obex+tok" })).toString("base64url");
    const body = (Buffer.isBuffer(payload) ? payload : Buffer.from(payload, "utf8")).toString("base64url");
    const input = Buffer.from(`${hdr}.${body}`, "utf8");
    const sig = signEntry(entry, input);
    return `${hdr}.${body}.${sig.toString("base64url")}`;
  }

  verify(token) {
    if (typeof token !== "string") throw new Error("obex: invalid signed token");
    const parts = token.split(".");
    if (parts.length !== 3) throw new Error("obex: invalid signed token");
    let hdr;
    try {
      hdr = JSON.parse(decodeBase64Url(parts[0], "token header").toString("utf8"));
    } catch {
      throw new Error("obex: invalid signed token");
    }
    if (hdr === null || typeof hdr !== "object" || Array.isArray(hdr) || typeof hdr.alg !== "string" || typeof hdr.kid !== "string") {
      throw new Error("obex: invalid signed token");
    }
    if (!this.allowedAlgs.includes(hdr.alg)) {
      throw new Error(`obex: algorithm disallowed by policy: ${hdr.alg}`);
    }
    const entry = Object.hasOwn(this.keys, hdr.kid) ? this.keys[hdr.kid] : undefined;
    if (!entry) throw new Error(`obex: unknown key id: ${hdr.kid}`);
    if (entry.alg !== hdr.alg) throw new Error("obex: algorithm mismatch");
    if (isEntryRetired(hdr.kid, this.active, entry.retireAfter)) {
      throw new Error(`obex: key has retired: ${hdr.kid}`);
    }

    const input = Buffer.from(`${parts[0]}.${parts[1]}`, "utf8");
    const sig = decodeBase64Url(parts[2], "signature");
    if (!verifyEntry(entry, input, sig)) {
      throw new Error("obex: invalid signature");
    }
    const payload = parts[1] === "" ? Buffer.alloc(0) : decodeBase64Url(parts[1], "payload");
    return {
      payload,
      keyId: hdr.kid,
      alg: hdr.alg,
    };
  }
}

function hmacParams(alg) {
  if (alg === "HS256") return { hash: "sha256", minBytes: 32 };
  if (alg === "HS384") return { hash: "sha384", minBytes: 48 };
  if (alg === "HS512") return { hash: "sha512", minBytes: 64 };
  return null;
}

function signEntry(entry, msg) {
  const hp = hmacParams(entry.alg);
  if (hp) {
    const key = decodeBase64Url(entry.secret || "", `${entry.alg} secret`);
    if (key.length < hp.minBytes) {
      throw new Error(`obex: invalid ${entry.alg} secret`);
    }
    return createHmac(hp.hash, key).update(msg).digest();
  }
  if (entry.alg === "EdDSA") {
    const key = createPrivateKey(entry.privatePem);
    if (key.asymmetricKeyType !== "ed25519") {
      throw new Error("obex: key type mismatch for EdDSA");
    }
    return cryptoSign(null, msg, key);
  }
  if (entry.alg === "ES384") {
    const key = createPrivateKey(entry.privatePem);
    if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "secp384r1") {
      throw new Error("obex: key type mismatch for ES384");
    }
    return cryptoSign("sha384", msg, { key, dsaEncoding: "ieee-p1363" });
  }
  if (entry.alg === "ML-DSA-65") {
    const key = createPrivateKey(entry.privatePem);
    if (key.asymmetricKeyType !== "ml-dsa-65") {
      throw new Error("obex: key type mismatch for ML-DSA-65");
    }
    return cryptoSign(null, msg, key);
  }
  throw new Error(`obex: unsupported signing algorithm: ${entry.alg}`);
}

function verifyEntry(entry, msg, sig) {
  if (hmacParams(entry.alg)) {
    const expected = signEntry(entry, msg);
    return expected.length === sig.length && timingSafeEqual(expected, sig);
  }
  if (entry.alg === "EdDSA") {
    const key = createPublicKey(entry.publicPem);
    if (key.asymmetricKeyType !== "ed25519") {
      throw new Error("obex: key type mismatch for EdDSA");
    }
    if (sig.length !== 64) {
      return false;
    }
    return cryptoVerify(null, msg, key, sig);
  }
  if (entry.alg === "ES384") {
    const key = createPublicKey(entry.publicPem);
    if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "secp384r1") {
      throw new Error("obex: key type mismatch for ES384");
    }
    if (sig.length !== 96) {
      return false;
    }
    return cryptoVerify("sha384", msg, { key, dsaEncoding: "ieee-p1363" }, sig);
  }
  if (entry.alg === "ML-DSA-65") {
    const key = createPublicKey(entry.publicPem);
    if (key.asymmetricKeyType !== "ml-dsa-65") {
      throw new Error("obex: key type mismatch for ML-DSA-65");
    }
    if (sig.length !== 3309) {
      return false;
    }
    return cryptoVerify(null, msg, key, sig);
  }
  throw new Error(`obex: unsupported signing algorithm: ${entry.alg}`);
}
