export type AEADAlg = "aes-256-gcm" | "chacha20-poly1305";

export interface AEADKeyEntry {
  alg: AEADAlg;
  key: string;
  retireAfter?: string;
}

export interface AEADKeyringSpec {
  active: string;
  allowedAlgs?: string[];
  retirePolicy?: string;
  graceSeconds?: number;
  keys: Record<string, AEADKeyEntry>;
}

export type SigningAlg = "HS256" | "HS384" | "HS512" | "EdDSA" | "ES384" | "ML-DSA-65";

export interface SigningKeyEntry {
  alg: SigningAlg;
  secret?: string;
  privatePem?: string;
  publicPem?: string;
  retireAfter?: string;
}

export interface SigningKeyringSpec {
  active: string;
  allowedAlgs?: string[];
  retirePolicy?: string;
  graceSeconds?: number;
  keys: Record<string, SigningKeyEntry>;
}

export function generateAEADKey(alg?: AEADAlg): AEADKeyEntry;
export function generateSigningKey(alg?: SigningAlg): SigningKeyEntry;

export class AEADKeyring {
  active: string;
  allowedAlgs: string[];
  keys: Record<string, AEADKeyEntry>;
  constructor(spec: AEADKeyringSpec);
  static fromJSON(raw: string | AEADKeyringSpec): AEADKeyring;
  seal(plaintext: string | Buffer, aad?: string | Buffer): string;
  open(envelope: string, aad?: string | Buffer): { plaintext: Buffer; keyId: string; alg: string };
}

export class SigningKeyring {
  active: string;
  allowedAlgs: string[];
  keys: Record<string, SigningKeyEntry>;
  constructor(spec: SigningKeyringSpec);
  static fromJSON(raw: string | SigningKeyringSpec): SigningKeyring;
  sign(payload: string | Buffer): string;
  verify(token: string): { payload: Buffer; keyId: string; alg: string };
}
