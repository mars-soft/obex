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

export function generateAEADKey(alg = "aes-256-gcm") {
  if (alg !== "aes-256-gcm") {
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
    this.allowedAlgs = spec.allowedAlgs ?? ["aes-256-gcm"];
    this.keys = { ...spec.keys };
    if (!this.active || !this.keys[this.active]) {
      throw new Error("obex: keyring missing active key");
    }
  }

  static fromJSON(raw) {
    return new AEADKeyring(typeof raw === "string" ? JSON.parse(raw) : raw);
  }

  seal(plaintext, aad = "") {
    const entry = this.keys[this.active];
    if (!entry) throw new Error(`obex: unknown key id: ${this.active}`);
    if (!this.allowedAlgs.includes(entry.alg)) {
      throw new Error(`obex: algorithm disallowed by policy: ${entry.alg}`);
    }
    const rawKey = Buffer.from(entry.key, "base64url");
    if (rawKey.length !== 32) throw new Error("obex: invalid 32-byte key");
    const nonce = randomBytes(GCM_NONCE_BYTES);
    const cipher = createCipheriv("aes-256-gcm", rawKey, nonce);
    if (aad) cipher.setAAD(Buffer.isBuffer(aad) ? aad : Buffer.from(aad, "utf8"));
    const ptBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext, "utf8");
    const ct = Buffer.concat([cipher.update(ptBuf), cipher.final()]);
    const tag = cipher.getAuthTag();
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
    const parts = envelope.split(":");
    if (parts.length !== 6 || parts[0] !== ENVELOPE_VER) {
      throw new Error("obex: invalid aead envelope");
    }
    const [, alg, kid, nonceB64, ctB64, tagB64] = parts;
    if (!this.allowedAlgs.includes(alg)) {
      throw new Error(`obex: algorithm disallowed by policy: ${alg}`);
    }
    const entry = this.keys[kid];
    if (!entry) throw new Error(`obex: unknown key id: ${kid}`);
    if (entry.alg !== alg) throw new Error("obex: envelope algorithm mismatch");

    const rawKey = Buffer.from(entry.key, "base64url");
    const nonce = Buffer.from(nonceB64, "base64url");
    const ct = Buffer.from(ctB64, "base64url");
    const tag = Buffer.from(tagB64, "base64url");
    if (nonce.length !== GCM_NONCE_BYTES || tag.length !== GCM_TAG_BYTES) {
      throw new Error("obex: malformed nonce or tag");
    }
    const decipher = createDecipheriv("aes-256-gcm", rawKey, nonce);
    if (aad) decipher.setAAD(Buffer.isBuffer(aad) ? aad : Buffer.from(aad, "utf8"));
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(ct), decipher.final()]);
    return { plaintext, keyId: kid, alg };
  }
}

export class SigningKeyring {
  constructor(spec) {
    this.active = spec.active;
    this.allowedAlgs = spec.allowedAlgs ?? ["HS256", "HS384", "HS512", "EdDSA", "ES384", "ML-DSA-65"];
    this.keys = { ...spec.keys };
    if (!this.active || !this.keys[this.active]) {
      throw new Error("obex: signing keyring missing active key");
    }
  }

  static fromJSON(raw) {
    return new SigningKeyring(typeof raw === "string" ? JSON.parse(raw) : raw);
  }

  sign(payload) {
    const entry = this.keys[this.active];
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
    const parts = token.split(".");
    if (parts.length !== 3) throw new Error("obex: invalid signed token");
    const hdr = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    if (!this.allowedAlgs.includes(hdr.alg)) {
      throw new Error(`obex: algorithm disallowed by policy: ${hdr.alg}`);
    }
    const entry = this.keys[hdr.kid];
    if (!entry) throw new Error(`obex: unknown key id: ${hdr.kid}`);
    if (entry.alg !== hdr.alg) throw new Error("obex: algorithm mismatch");

    const input = Buffer.from(`${parts[0]}.${parts[1]}`, "utf8");
    const sig = Buffer.from(parts[2], "base64url");
    if (!verifyEntry(entry, input, sig)) {
      throw new Error("obex: invalid signature");
    }
    return {
      payload: Buffer.from(parts[1], "base64url"),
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
    const key = Buffer.from(entry.secret || "", "base64url");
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
