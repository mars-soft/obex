package helpergen

import "fmt"

func renderTSHelper(envVar, defaultFile string) string {
	return fmt.Sprintf(`import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from "node:crypto";
import { readFileSync } from "node:fs";

export const OBEX_MANAGED_CRYPTO_HELPER = true;

export interface SigningKeyEntry {
  alg: string;
  secret?: string;
  privatePem?: string;
  publicPem?: string;
  retireAfter?: string;
}

export interface SigningKeyringSpec {
  active: string;
  allowedAlgs?: string[];
  retirePolicy?: string;
  keys: Record<string, SigningKeyEntry>;
}

export interface AEADKeyEntry {
  alg: string;
  key: string;
  retireAfter?: string;
}

export interface AEADKeyringSpec {
  active: string;
  allowedAlgs?: string[];
  retirePolicy?: string;
  keys: Record<string, AEADKeyEntry>;
}

export interface KeyringSource {
  envVar?: string;
  filePath?: string;
  rawJson?: string;
}

const DEFAULT_ENV_VAR = %q;
const DEFAULT_FILE = %q;
const ENVELOPE_VER = "v1";
const GCM_NONCE_BYTES = 12;
const GCM_TAG_BYTES = 16;
const B64U_RE = /^[A-Za-z0-9_-]+$/;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

function validateKeyId(kid: string): void {
  if (typeof kid !== "string" || kid.length === 0 || kid.length > 128 || /[:\x00-\x20\x7f]/.test(kid)) {
    throw new Error("obex: invalid key id");
  }
}

function decodeBase64Url(str: string | undefined, label: string): Buffer {
  if (typeof str !== "string" || str.length === 0 || !B64U_RE.test(str)) {
    throw new Error("obex: invalid " + label);
  }
  return Buffer.from(str, "base64url");
}

function isEntryRetired(kid: string, active: string, retireAfter?: string): boolean {
  if (kid === active || !retireAfter) return false;
  const trimmed = String(retireAfter).trim();
  if (!trimmed) return false;
  if (!RFC3339_RE.test(trimmed)) return true;
  const ts = Date.parse(trimmed);
  if (Number.isNaN(ts)) return true;
  return Date.now() >= ts;
}

function hmacKeyAndAlg(alg: string, secret?: string): { hashAlg: string; key: Buffer } {
  if (!secret) throw new Error("obex: missing HMAC secret");
  const minBytes = alg === "HS384" ? 48 : alg === "HS512" ? 64 : 32;
  const hashAlg = alg === "HS384" ? "sha384" : alg === "HS512" ? "sha512" : "sha256";
  const key = decodeBase64Url(secret, alg + " secret");
  if (key.length < minBytes) throw new Error("obex: invalid " + alg + " secret");
  return { hashAlg, key };
}

function loadRawKeyring(src: KeyringSource = {}): unknown {
  if (src.rawJson) return JSON.parse(src.rawJson);
  const envKey = src.envVar ?? DEFAULT_ENV_VAR;
  const fromEnv = process.env[envKey];
  if (fromEnv && fromEnv.trim()) return JSON.parse(fromEnv);
  const path = src.filePath ?? process.env.OBEX_KEYRING_PATH ?? DEFAULT_FILE;
  return JSON.parse(readFileSync(path, "utf8"));
}

export function loadSigningKeyring(src: KeyringSource = {}): ObexSigner {
  return new ObexSigner(loadRawKeyring(src) as SigningKeyringSpec);
}

export function loadAEADKeyring(src: KeyringSource = {}): ObexCipher {
  return new ObexCipher(loadRawKeyring(src) as AEADKeyringSpec);
}

export class ObexSigner {
  readonly active: string;
  readonly allowedAlgs: string[];
  readonly retirePolicy: string;
  readonly keys: Record<string, SigningKeyEntry>;

  constructor(spec: SigningKeyringSpec) {
    this.active = spec.active;
    this.allowedAlgs = spec.allowedAlgs ?? ["HS256", "HS384", "HS512", "EdDSA", "ES384"];
    this.retirePolicy = String(spec.retirePolicy ?? "").trim().toLowerCase();
    this.keys = Object.assign(Object.create(null), spec.keys);
    validateKeyId(this.active);
    if (!Object.hasOwn(this.keys, this.active) || !this.keys[this.active]) {
      throw new Error("obex: signing keyring missing active key");
    }
    for (const kid of Object.keys(this.keys)) {
      validateKeyId(kid);
    }
  }

  signToken(payload: Record<string, unknown> | Buffer | string): string {
    validateKeyId(this.active);
    const entry = Object.hasOwn(this.keys, this.active) ? this.keys[this.active] : undefined;
    if (!entry) throw new Error("obex: unknown active key id");
    if (!this.allowedAlgs.includes(entry.alg)) {
      throw new Error("obex: algorithm disallowed by policy: " + entry.alg);
    }
    const header = Buffer.from(
      JSON.stringify({ alg: entry.alg, kid: this.active, typ: "obex+tok" })
    ).toString("base64url");
    const bodyBuf = Buffer.isBuffer(payload)
      ? payload
      : Buffer.from(typeof payload === "string" ? payload : JSON.stringify(payload), "utf8");
    const body = bodyBuf.toString("base64url");
    const signingInput = header + "." + body;
    let sig: Buffer;
    if (entry.alg === "HS256" || entry.alg === "HS384" || entry.alg === "HS512") {
      const { hashAlg, key } = hmacKeyAndAlg(entry.alg, entry.secret);
      sig = createHmac(hashAlg, key).update(signingInput).digest();
    } else if (entry.alg === "EdDSA") {
      if (!entry.privatePem) throw new Error("obex: missing EdDSA privatePem");
      const priv = createPrivateKey(entry.privatePem);
      if (priv.asymmetricKeyType !== "ed25519") {
        throw new Error("obex: key type mismatch for EdDSA");
      }
      sig = cryptoSign(null, Buffer.from(signingInput, "utf8"), priv);
    } else if (entry.alg === "ES384") {
      if (!entry.privatePem) throw new Error("obex: missing ECDSA privatePem");
      const priv = createPrivateKey(entry.privatePem);
      if (priv.asymmetricKeyType !== "ec" || priv.asymmetricKeyDetails?.namedCurve !== "secp384r1") {
        throw new Error("obex: ecdsa key curve mismatch");
      }
      sig = cryptoSign("sha384", Buffer.from(signingInput, "utf8"), {
        key: priv,
        dsaEncoding: "ieee-p1363",
      });
    } else {
      throw new Error("obex: unsupported signing alg: " + entry.alg);
    }
    return signingInput + "." + sig.toString("base64url");
  }

  verifyToken<T = Record<string, unknown>>(
    token: string,
    legacyVerify?: (rawToken: string) => T | null
  ): { payload: T; keyId: string; alg: string } {
    if (typeof token !== "string") throw new Error("obex: invalid signed token");
    const parts = token.split(".");
    if (parts.length !== 3) {
      if (legacyVerify && this.retirePolicy !== "immediate") {
        const legacy = legacyVerify(token);
        if (legacy !== null) return { payload: legacy, keyId: "legacy", alg: "legacy" };
      }
      throw new Error("obex: invalid signed token");
    }
    const [hdrB64, bodyB64, sigB64] = parts;
    let hdrRaw: unknown;
    try {
      hdrRaw = JSON.parse(decodeBase64Url(hdrB64, "token header").toString("utf8"));
    } catch {
      throw new Error("obex: invalid signed token");
    }
    if (hdrRaw === null || typeof hdrRaw !== "object" || Array.isArray(hdrRaw)) {
      throw new Error("obex: invalid signed token");
    }
    const hdr = hdrRaw as { alg?: unknown; kid?: unknown; typ?: unknown };
    const kid = typeof hdr.kid === "string" ? hdr.kid : "";
    const alg = typeof hdr.alg === "string" ? hdr.alg : "";
    const entry = kid && Object.hasOwn(this.keys, kid) ? this.keys[kid] : undefined;
    if (!entry) {
      if (legacyVerify && this.retirePolicy !== "immediate" && hdr.typ !== "obex+tok") {
        const legacy = legacyVerify(token);
        if (legacy !== null) return { payload: legacy, keyId: "legacy", alg: "legacy" };
      }
      throw new Error("obex: unknown key id: " + kid);
    }
    if (!alg || entry.alg !== alg || !this.allowedAlgs.includes(alg)) {
      throw new Error("obex: disallowed or mismatched alg: " + alg);
    }
    if (isEntryRetired(kid, this.active, entry.retireAfter)) {
      throw new Error("obex: key has retired: " + kid);
    }
    const signingInput = hdrB64 + "." + bodyB64;
    const sig = decodeBase64Url(sigB64, "signature");
    let valid = false;
    if (entry.alg === "HS256" || entry.alg === "HS384" || entry.alg === "HS512") {
      const { hashAlg, key } = hmacKeyAndAlg(entry.alg, entry.secret);
      const want = createHmac(hashAlg, key).update(signingInput).digest();
      valid = want.length === sig.length && timingSafeEqual(want, sig);
    } else if (entry.alg === "EdDSA") {
      const pub = entry.publicPem ? createPublicKey(entry.publicPem) : createPublicKey(createPrivateKey(entry.privatePem!));
      if (pub.asymmetricKeyType !== "ed25519") {
        throw new Error("obex: key type mismatch for EdDSA");
      }
      valid = sig.length === 64 && cryptoVerify(null, Buffer.from(signingInput, "utf8"), pub, sig);
    } else if (entry.alg === "ES384") {
      const pub = entry.publicPem ? createPublicKey(entry.publicPem) : createPublicKey(createPrivateKey(entry.privatePem!));
      if (pub.asymmetricKeyType !== "ec" || pub.asymmetricKeyDetails?.namedCurve !== "secp384r1") {
        throw new Error("obex: ecdsa key curve mismatch");
      }
      valid = sig.length === 96 && cryptoVerify("sha384", Buffer.from(signingInput, "utf8"), { key: pub, dsaEncoding: "ieee-p1363" }, sig);
    }
    if (!valid) throw new Error("obex: invalid signature");
    const rawBody = (bodyB64 === "" ? Buffer.alloc(0) : decodeBase64Url(bodyB64, "payload")).toString("utf8");
    return { payload: JSON.parse(rawBody) as T, keyId: kid, alg };
  }
}

export class ObexCipher {
  readonly active: string;
  readonly allowedAlgs: string[];
  readonly retirePolicy: string;
  readonly keys: Record<string, AEADKeyEntry>;

  constructor(spec: AEADKeyringSpec) {
    this.active = spec.active;
    this.allowedAlgs = spec.allowedAlgs ?? ["aes-256-gcm", "chacha20-poly1305"];
    this.retirePolicy = String(spec.retirePolicy ?? "").trim().toLowerCase();
    this.keys = Object.assign(Object.create(null), spec.keys);
    validateKeyId(this.active);
    if (!Object.hasOwn(this.keys, this.active) || !this.keys[this.active]) {
      throw new Error("obex: aead keyring missing active key");
    }
    for (const kid of Object.keys(this.keys)) {
      validateKeyId(kid);
    }
  }

  sealData(plaintext: Buffer | string, aad = ""): string {
    validateKeyId(this.active);
    const entry = Object.hasOwn(this.keys, this.active) ? this.keys[this.active] : undefined;
    if (!entry || (entry.alg !== "aes-256-gcm" && entry.alg !== "chacha20-poly1305") || !this.allowedAlgs.includes(entry.alg)) {
      throw new Error("obex: disallowed aead alg");
    }
    const rawKey = decodeBase64Url(entry.key, "32-byte key");
    if (rawKey.length !== 32) throw new Error("obex: invalid 32-byte key");
    const nonce = randomBytes(GCM_NONCE_BYTES);
    const pt = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext, "utf8");
    let ct: Buffer;
    let tag: Buffer;
    if (entry.alg === "chacha20-poly1305") {
      const cipher = createCipheriv("chacha20-poly1305", rawKey, nonce, { authTagLength: GCM_TAG_BYTES });
      if (aad) cipher.setAAD(Buffer.from(aad, "utf8"), { plaintextLength: pt.length });
      ct = Buffer.concat([cipher.update(pt), cipher.final()]);
      tag = cipher.getAuthTag();
    } else {
      const cipher = createCipheriv("aes-256-gcm", rawKey, nonce);
      if (aad) cipher.setAAD(Buffer.from(aad, "utf8"), { plaintextLength: pt.length });
      ct = Buffer.concat([cipher.update(pt), cipher.final()]);
      tag = cipher.getAuthTag();
    }
    return [ENVELOPE_VER, entry.alg, this.active, nonce.toString("base64url"), ct.toString("base64url"), tag.toString("base64url")].join(":");
  }

  openData(envelope: string, aad = "", legacyOpen?: (raw: string) => Buffer | null): { plaintext: Buffer; keyId: string; alg: string } {
    if (typeof envelope !== "string") throw new Error("obex: invalid aead envelope");
    const parts = envelope.split(":");
    if (parts.length !== 6 || parts[0] !== ENVELOPE_VER) {
      if (legacyOpen && this.retirePolicy !== "immediate") {
        const pt = legacyOpen(envelope);
        if (pt !== null) return { plaintext: pt, keyId: "legacy", alg: "legacy" };
      }
      throw new Error("obex: invalid aead envelope");
    }
    const [, alg, kid, nonceB64, ctB64, tagB64] = parts;
    const entry = Object.hasOwn(this.keys, kid) ? this.keys[kid] : undefined;
    if (!entry || (entry.alg !== "aes-256-gcm" && entry.alg !== "chacha20-poly1305") || entry.alg !== alg || !this.allowedAlgs.includes(alg)) {
      throw new Error("obex: unknown key or disallowed alg");
    }
    if (isEntryRetired(kid, this.active, entry.retireAfter)) {
      throw new Error("obex: key has retired: " + kid);
    }
    const rawKey = decodeBase64Url(entry.key, "32-byte key");
    if (rawKey.length !== 32) throw new Error("obex: invalid 32-byte key");
    const nonce = decodeBase64Url(nonceB64, "nonce");
    const ct = ctB64 === "" ? Buffer.alloc(0) : decodeBase64Url(ctB64, "ciphertext");
    const tag = decodeBase64Url(tagB64, "tag");
    if (nonce.length !== GCM_NONCE_BYTES || tag.length !== GCM_TAG_BYTES) {
      throw new Error("obex: malformed nonce or tag");
    }
    let pt: Buffer;
    if (entry.alg === "chacha20-poly1305") {
      const decipher = createDecipheriv("chacha20-poly1305", rawKey, nonce, { authTagLength: GCM_TAG_BYTES });
      if (aad) decipher.setAAD(Buffer.from(aad, "utf8"), { plaintextLength: ct.length });
      decipher.setAuthTag(tag);
      pt = Buffer.concat([decipher.update(ct), decipher.final()]);
    } else {
      const decipher = createDecipheriv("aes-256-gcm", rawKey, nonce);
      if (aad) decipher.setAAD(Buffer.from(aad, "utf8"), { plaintextLength: ct.length });
      decipher.setAuthTag(tag);
      pt = Buffer.concat([decipher.update(ct), decipher.final()]);
    }
    return { plaintext: pt, keyId: kid, alg };
  }

  needsReencrypt(envelope: string): boolean {
    const parts = envelope.split(":");
    if (parts.length !== 6 || parts[0] !== ENVELOPE_VER) return true;
    return parts[2] !== this.active;
  }
}
`, envVar, defaultFile)
}
