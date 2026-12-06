package helpergen

import "fmt"

func renderPyHelper(envVar, defaultFile string) string {
	return fmt.Sprintf(`import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
from typing import Any, Callable, Optional, Tuple

OBEX_MANAGED_CRYPTO_HELPER = True

DEFAULT_ENV_VAR = %q
DEFAULT_FILE = %q
ENVELOPE_VER = "v1"
_B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _validate_kid(kid: Any) -> None:
    if not isinstance(kid, str) or not kid or len(kid) > 128 or any(c == ":" or ord(c) <= 0x20 or ord(c) == 0x7F for c in kid):
        raise ValueError("obex: invalid key id")


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    if not isinstance(text, str) or (text and not _B64U_RE.match(text)):
        raise ValueError("obex: invalid base64url")
    if not text:
        return b""
    pad = "=" * ((4 - len(text) %% 4) %% 4)
    return base64.urlsafe_b64decode(text + pad)


def _is_retired(kid: str, active: str, retire_after: Any) -> bool:
    if kid == active or not retire_after:
        return False
    raw = str(retire_after).strip()
    if not raw:
        return False
    try:
        iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            return True
        return datetime.now(timezone.utc) >= dt.astimezone(timezone.utc)
    except ValueError:
        return True


def _hmac_key_and_digest(alg: str, raw_secret: Any):
    if not isinstance(raw_secret, str) or not raw_secret:
        raise ValueError("obex: missing HMAC secret")
    min_len = 48 if alg == "HS384" else (64 if alg == "HS512" else 32)
    digestmod = hashlib.sha384 if alg == "HS384" else (hashlib.sha512 if alg == "HS512" else hashlib.sha256)
    sec = _b64u_decode(raw_secret)
    if len(sec) < min_len:
        raise ValueError("obex: invalid HMAC secret")
    return sec, digestmod


def _load_spec(env_var: Optional[str] = None, file_path: Optional[str] = None, raw_json: Optional[str] = None) -> dict:
    if raw_json:
        return json.loads(raw_json)
    env_key = env_var or DEFAULT_ENV_VAR
    from_env = os.environ.get(env_key, "").strip()
    if from_env:
        return json.loads(from_env)
    path = file_path or os.environ.get("OBEX_KEYRING_PATH", "").strip() or DEFAULT_FILE
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_signer(env_var: Optional[str] = None, file_path: Optional[str] = None, raw_json: Optional[str] = None) -> "ObexSigner":
    return ObexSigner(_load_spec(env_var, file_path, raw_json))


def load_cipher(env_var: Optional[str] = None, file_path: Optional[str] = None, raw_json: Optional[str] = None) -> "ObexCipher":
    return ObexCipher(_load_spec(env_var, file_path, raw_json))


class ObexSigner:
    def __init__(self, spec: dict):
        self.active: str = spec["active"]
        self.allowed_algs = spec.get("allowedAlgs") or ["HS256", "HS384", "HS512", "EdDSA", "ES384"]
        self.retire_policy = str(spec.get("retirePolicy") or "").strip().lower()
        self.keys: dict = dict(spec["keys"])
        _validate_kid(self.active)
        if self.active not in self.keys:
            raise ValueError("obex: signing keyring missing active key")
        for kid in self.keys:
            _validate_kid(kid)

    def sign_token(self, payload: Any) -> str:
        _validate_kid(self.active)
        entry = self.keys[self.active]
        alg = entry["alg"]
        if alg not in self.allowed_algs:
            raise ValueError(f"obex: disallowed alg: {alg}")
        hdr = _b64u_encode(json.dumps({"alg": alg, "kid": self.active, "typ": "obex+tok"}, separators=(",", ":")).encode("utf-8"))
        body_bytes = payload if isinstance(payload, bytes) else (payload.encode("utf-8") if isinstance(payload, str) else json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{hdr}.{_b64u_encode(body_bytes)}".encode("utf-8")
        if alg in ("HS256", "HS384", "HS512"):
            sec, digestmod = _hmac_key_and_digest(alg, entry.get("secret", ""))
            sig = hmac.new(sec, signing_input, digestmod).digest()
        elif alg == "EdDSA":
            from cryptography.hazmat.primitives.asymmetric import ed25519
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
            priv = load_pem_private_key(entry["privatePem"].encode("utf-8"), password=None)
            if not isinstance(priv, ed25519.Ed25519PrivateKey):
                raise ValueError("obex: key type mismatch for EdDSA")
            sig = priv.sign(signing_input)
        elif alg == "ES384":
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
            priv = load_pem_private_key(entry["privatePem"].encode("utf-8"), password=None)
            if not isinstance(priv, ec.EllipticCurvePrivateKey) or not isinstance(priv.curve, ec.SECP384R1):
                raise ValueError("obex: ecdsa key curve mismatch")
            r, s = decode_dss_signature(priv.sign(signing_input, ec.ECDSA(hashes.SHA384())))
            sig = r.to_bytes(48, "big") + s.to_bytes(48, "big")
        else:
            raise ValueError(f"obex: unsupported alg: {alg}")
        return f"{signing_input.decode('ascii')}.{_b64u_encode(sig)}"

    def verify_token(self, token: str, legacy_verify: Optional[Callable[[str], Any]] = None) -> Tuple[Any, str, str]:
        if not isinstance(token, str):
            raise ValueError("obex: invalid token")
        parts = token.split(".")
        if len(parts) != 3:
            if legacy_verify is not None and self.retire_policy != "immediate":
                res = legacy_verify(token)
                if res is not None:
                    return res, "legacy", "legacy"
            raise ValueError("obex: invalid token")
        try:
            hdr = json.loads(_b64u_decode(parts[0]).decode("utf-8"))
        except Exception as exc:
            raise ValueError("obex: invalid token") from exc
        if not isinstance(hdr, dict):
            raise ValueError("obex: invalid token")
        kid = hdr.get("kid", "")
        alg = hdr.get("alg", "")
        if not isinstance(kid, str) or not isinstance(alg, str):
            raise ValueError("obex: invalid token")
        entry = self.keys.get(kid)
        if not entry:
            if legacy_verify is not None and self.retire_policy != "immediate" and hdr.get("typ") != "obex+tok":
                res = legacy_verify(token)
                if res is not None:
                    return res, "legacy", "legacy"
            raise ValueError(f"obex: unknown key id: {kid}")
        if entry["alg"] != alg or alg not in self.allowed_algs:
            raise ValueError(f"obex: disallowed or mismatched alg: {alg}")
        if _is_retired(kid, self.active, entry.get("retireAfter")):
            raise ValueError(f"obex: key has retired: {kid}")
        signing_input = f"{parts[0]}.{parts[1]}".encode("utf-8")
        sig = _b64u_decode(parts[2])
        if alg in ("HS256", "HS384", "HS512"):
            sec, digestmod = _hmac_key_and_digest(alg, entry.get("secret", ""))
            want = hmac.new(sec, signing_input, digestmod).digest()
            if not hmac.compare_digest(want, sig):
                raise ValueError("obex: invalid signature")
        elif alg == "EdDSA":
            if len(sig) != 64:
                raise ValueError("obex: invalid EdDSA signature length")
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric import ed25519
            from cryptography.hazmat.primitives.serialization import load_pem_public_key
            pub = load_pem_public_key(entry["publicPem"].encode("utf-8"))
            if not isinstance(pub, ed25519.Ed25519PublicKey):
                raise ValueError("obex: key type mismatch for EdDSA")
            try:
                pub.verify(sig, signing_input)
            except InvalidSignature as exc:
                raise ValueError("obex: invalid signature") from exc
        elif alg == "ES384":
            if len(sig) != 96:
                raise ValueError("obex: invalid ECDSA signature length")
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
            from cryptography.hazmat.primitives.serialization import load_pem_public_key
            pub = load_pem_public_key(entry["publicPem"].encode("utf-8"))
            if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP384R1):
                raise ValueError("obex: ecdsa key curve mismatch")
            der = encode_dss_signature(int.from_bytes(sig[:48], "big"), int.from_bytes(sig[48:], "big"))
            try:
                pub.verify(der, signing_input, ec.ECDSA(hashes.SHA384()))
            except InvalidSignature as exc:
                raise ValueError("obex: invalid signature") from exc
        else:
            raise ValueError(f"obex: unsupported alg: {alg}")
        return json.loads(_b64u_decode(parts[1]).decode("utf-8")), kid, alg


class ObexCipher:
    def __init__(self, spec: dict):
        self.active: str = spec["active"]
        self.allowed_algs = spec.get("allowedAlgs") or ["aes-256-gcm", "chacha20-poly1305"]
        self.retire_policy = str(spec.get("retirePolicy") or "").strip().lower()
        self.keys: dict = dict(spec["keys"])
        _validate_kid(self.active)
        if self.active not in self.keys:
            raise ValueError("obex: aead keyring missing active key")
        for kid in self.keys:
            _validate_kid(kid)

    def seal_data(self, plaintext: bytes, aad: bytes = b"") -> str:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
        _validate_kid(self.active)
        entry = self.keys[self.active]
        if entry["alg"] not in ("aes-256-gcm", "chacha20-poly1305") or entry["alg"] not in self.allowed_algs:
            raise ValueError(f"obex: disallowed alg: {entry['alg']}")
        key = _b64u_decode(entry["key"])
        if len(key) != 32:
            raise ValueError("obex: invalid 32-byte key")
        nonce = os.urandom(12)
        aead = ChaCha20Poly1305(key) if entry["alg"] == "chacha20-poly1305" else AESGCM(key)
        sealed = aead.encrypt(nonce, plaintext, aad or None)
        ct, tag = sealed[:-16], sealed[-16:]
        return ":".join([ENVELOPE_VER, entry["alg"], self.active, _b64u_encode(nonce), _b64u_encode(ct), _b64u_encode(tag)])

    def open_data(self, envelope: str, aad: bytes = b"", legacy_open: Optional[Callable[[str], Optional[bytes]]] = None) -> Tuple[bytes, str, str]:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
        if not isinstance(envelope, str):
            raise ValueError("obex: invalid aead envelope")
        parts = envelope.split(":")
        if len(parts) != 6 or parts[0] != ENVELOPE_VER:
            if legacy_open is not None and self.retire_policy != "immediate":
                pt = legacy_open(envelope)
                if pt is not None:
                    return pt, "legacy", "legacy"
            raise ValueError("obex: invalid aead envelope")
        _, alg, kid, nonce_b64, ct_b64, tag_b64 = parts
        entry = self.keys.get(kid)
        if not entry or entry["alg"] not in ("aes-256-gcm", "chacha20-poly1305") or entry["alg"] != alg or alg not in self.allowed_algs:
            raise ValueError("obex: unknown key or disallowed alg")
        if _is_retired(kid, self.active, entry.get("retireAfter")):
            raise ValueError(f"obex: key has retired: {kid}")
        key = _b64u_decode(entry["key"])
        if len(key) != 32:
            raise ValueError("obex: invalid 32-byte key")
        nonce = _b64u_decode(nonce_b64)
        ct = _b64u_decode(ct_b64)
        tag = _b64u_decode(tag_b64)
        if len(nonce) != 12 or len(tag) != 16:
            raise ValueError("obex: malformed nonce or tag")
        aead = ChaCha20Poly1305(key) if entry["alg"] == "chacha20-poly1305" else AESGCM(key)
        pt = aead.decrypt(nonce, ct + tag, aad or None)
        return pt, kid, alg

    def needs_reencrypt(self, envelope: str) -> bool:
        parts = envelope.split(":")
        return len(parts) != 6 or parts[0] != ENVELOPE_VER or parts[2] != self.active
`, envVar, defaultFile)
}
