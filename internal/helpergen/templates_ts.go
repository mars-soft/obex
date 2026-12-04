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
}

export interface SigningKeyringSpec {
  active: string;
  allowedAlgs?: string[];
  keys: Record<string, SigningKeyEntry>;
}

export interface AEADKeyEntry {
  alg: string;
  key: string;
}

export interface AEADKeyringSpec {
  active: string;
  allowedAlgs?: string[];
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
  readonly keys: Record<string, SigningKeyEntry>;

  constructor(spec: SigningKeyringSpec) {
    this.active = spec.active;
    this.allowedAlgs = spec.allowedAlgs ?? ["HS256", "HS384", "HS512", "EdDSA", "ES384"];
    this.keys = { ...spec.keys };
    if (!this.active || !this.keys[this.active]) {
      throw new Error("obex: signing keyring missing active key");
    }
  }

  signToken(payload: Record<string, unknown> | Buffer | string): string {
    const entry = this.keys[this.active];
    if (!entry) throw new Error("obex: unknown active key id");
    if (!this.allowedAlgs.includes(entry.alg)) {
      throw new Error("obex: algorithm disallowed by policy: " + entry.alg);
    }
    const header = Buffer.from(
      JSON.stringify({ alg: entry.alg, kid: this.active, typ: "JWT" })
    ).toString("base64url");
    const bodyBuf = Buffer.isBuffer(payload)
      ? payload
      : Buffer.from(typeof payload === "string" ? payload : JSON.stringify(payload), "utf8");
    const body = bodyBuf.toString("base64url");
    const signingInput = header + "." + body;
    let sig: Buffer;
    if (entry.alg === "HS256" || entry.alg === "HS384" || entry.alg === "HS512") {
      if (!entry.secret) throw new Error("obex: missing HMAC secret");
      const hashAlg = entry.alg === "HS384" ? "sha384" : entry.alg === "HS512" ? "sha512" : "sha256";
      sig = createHmac(hashAlg, Buffer.from(entry.secret, "base64url")).update(signingInput).digest();
    } else if (entry.alg === "EdDSA") {
      if (!entry.privatePem) throw new Error("obex: missing EdDSA privatePem");
      sig = cryptoSign(null, Buffer.from(signingInput, "utf8"), createPrivateKey(entry.privatePem));
    } else if (entry.alg === "ES384") {
      if (!entry.privatePem) throw new Error("obex: missing ECDSA privatePem");
      const priv = createPrivateKey(entry.privatePem);
      if (priv.asymmetricKeyDetails?.namedCurve !== "secp384r1") {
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
    const parts = token.split(".");
    if (parts.length !== 3) {
      if (legacyVerify) {
        const legacy = legacyVerify(token);
        if (legacy !== null) return { payload: legacy, keyId: "legacy", alg: "legacy" };
      }
      throw new Error("obex: invalid signed token");
    }
    const [hdrB64, bodyB64, sigB64] = parts;
    const hdr = JSON.parse(Buffer.from(hdrB64, "base64url").toString("utf8")) as {
      alg?: string;
      kid?: string;
    };
    const entry = hdr.kid && Object.prototype.hasOwnProperty.call(this.keys, hdr.kid) ? this.keys[hdr.kid] : undefined;
    if (!entry) {
      if (legacyVerify) {
        const legacy = legacyVerify(token);
        if (legacy !== null) return { payload: legacy, keyId: "legacy", alg: "legacy" };
      }
      throw new Error("obex: unknown key id: " + String(hdr.kid ?? ""));
    }
    if (!hdr.alg || entry.alg !== hdr.alg || !this.allowedAlgs.includes(hdr.alg)) {
      throw new Error("obex: disallowed or mismatched alg: " + String(hdr.alg ?? ""));
    }
    const signingInput = hdrB64 + "." + bodyB64;
    const sig = Buffer.from(sigB64, "base64url");
    let valid = false;
    if (entry.alg === "HS256" || entry.alg === "HS384" || entry.alg === "HS512") {
      if (!entry.secret) throw new Error("obex: missing HMAC secret");
      const hashAlg = entry.alg === "HS384" ? "sha384" : entry.alg === "HS512" ? "sha512" : "sha256";
      const want = createHmac(hashAlg, Buffer.from(entry.secret, "base64url")).update(signingInput).digest();
      valid = want.length === sig.length && timingSafeEqual(want, sig);
    } else if (entry.alg === "EdDSA") {
      const pub = entry.publicPem ? createPublicKey(entry.publicPem) : createPublicKey(createPrivateKey(entry.privatePem!));
      valid = cryptoVerify(null, Buffer.from(signingInput, "utf8"), pub, sig);
    } else if (entry.alg === "ES384") {
      const pub = entry.publicPem ? createPublicKey(entry.publicPem) : createPublicKey(createPrivateKey(entry.privatePem!));
      if (pub.asymmetricKeyDetails?.namedCurve !== "secp384r1") {
        throw new Error("obex: ecdsa key curve mismatch");
      }
      valid = sig.length === 96 && cryptoVerify("sha384", Buffer.from(signingInput, "utf8"), { key: pub, dsaEncoding: "ieee-p1363" }, sig);
    }
    if (!valid) throw new Error("obex: invalid signature");
    const rawBody = Buffer.from(bodyB64, "base64url").toString("utf8");
    return { payload: JSON.parse(rawBody) as T, keyId: hdr.kid!, alg: hdr.alg };
  }
}

export class ObexCipher {
  readonly active: string;
  readonly allowedAlgs: string[];
  readonly keys: Record<string, AEADKeyEntry>;

  constructor(spec: AEADKeyringSpec) {
    this.active = spec.active;
    this.allowedAlgs = spec.allowedAlgs ?? ["aes-256-gcm", "chacha20-poly1305"];
    this.keys = { ...spec.keys };
    if (!this.active || !this.keys[this.active]) {
      throw new Error("obex: aead keyring missing active key");
    }
  }

  sealData(plaintext: Buffer | string, aad = ""): string {
    const entry = this.keys[this.active];
    if (!entry || (entry.alg !== "aes-256-gcm" && entry.alg !== "chacha20-poly1305") || !this.allowedAlgs.includes(entry.alg)) {
      throw new Error("obex: disallowed aead alg");
    }
    const rawKey = Buffer.from(entry.key, "base64url");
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
    const parts = envelope.split(":");
    if (parts.length !== 6 || parts[0] !== ENVELOPE_VER) {
      if (legacyOpen) {
        const pt = legacyOpen(envelope);
        if (pt !== null) return { plaintext: pt, keyId: "legacy", alg: "legacy" };
      }
      throw new Error("obex: invalid aead envelope");
    }
    const [, alg, kid, nonceB64, ctB64, tagB64] = parts;
    const entry = Object.prototype.hasOwnProperty.call(this.keys, kid) ? this.keys[kid] : undefined;
    if (!entry || (entry.alg !== "aes-256-gcm" && entry.alg !== "chacha20-poly1305") || entry.alg !== alg || !this.allowedAlgs.includes(alg)) {
      throw new Error("obex: unknown key or disallowed alg");
    }
    const rawKey = Buffer.from(entry.key, "base64url");
    if (rawKey.length !== 32) throw new Error("obex: invalid 32-byte key");
    const nonce = Buffer.from(nonceB64, "base64url");
    const ct = Buffer.from(ctB64, "base64url");
    const tag = Buffer.from(tagB64, "base64url");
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
