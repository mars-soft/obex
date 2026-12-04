package scanner

import "strings"

type vendorMatch struct {
	name   string
	detail string
}

func isObexManagedHelper(content string) bool {
	return strings.Contains(content, "OBEX_MANAGED_CRYPTO_HELPER")
}

func detectVendorProtocol(rel, content string) (vendorMatch, bool) {
	lowerRel := strings.ToLower(rel)
	lower := strings.ToLower(content)

	if strings.Contains(lower, "obex:vendor-locked") {
		return vendorMatch{
			name:   "Vendor Protocol",
			detail: "Marked vendor-locked (obex:vendor-locked) — external party controls this algorithm.",
		}, true
	}

	if strings.Contains(lower, "firebase.messaging") ||
		strings.Contains(lower, "oauth2.googleapis.com/token") ||
		strings.Contains(lower, "googleapis.com/auth/") ||
		strings.Contains(lower, "mintgoogleserviceaccountjwt") ||
		strings.Contains(lower, "google-auth-library") {
		return vendorMatch{
			name:   "Google OAuth / FCM",
			detail: "Google service-account JWT (Google OAuth/FCM requires RS256; do not swap locally).",
		}, true
	}

	if strings.Contains(lower, "/cdn-cgi/access/certs") ||
		strings.Contains(lower, "cf-access-jwt-assertion") ||
		strings.Contains(lower, "cloudflareaccess.com") {
		return vendorMatch{
			name:   "Cloudflare Access",
			detail: "Cloudflare Access JWT verification (Cloudflare signs Access JWTs with RS256; edge TLS still supports X25519MLKEM768).",
		}, true
	}

	if strings.Contains(lower, "createremotejwkset") ||
		strings.Contains(lower, "appleid.apple.com") ||
		strings.Contains(lower, "accounts.google.com") ||
		strings.Contains(lower, "/.well-known/jwks.json") ||
		strings.Contains(lower, "googleapis.com/oauth2/v3/certs") ||
		strings.Contains(lowerRel, "jwkskeycache") ||
		(strings.Contains(lower, "verifyidtoken") && (strings.Contains(lower, "oidc") || strings.Contains(lower, "jwks"))) {
		return vendorMatch{
			name:   "OIDC / JWKS",
			detail: "Third-party OIDC/JWKS identity token verification (upstream provider controls the signing algorithm).",
		}, true
	}

	if (strings.Contains(lowerRel, "webauthn") || strings.Contains(lower, "webauthn")) &&
		(strings.Contains(lower, "attestation") || strings.Contains(lower, "authenticatordata") || strings.Contains(lower, "cose") || strings.Contains(lower, "rp_id") || strings.Contains(lower, "rpid")) {
		return vendorMatch{
			name:   "WebAuthn / FIDO2",
			detail: "WebAuthn/FIDO2 passkey verification (algorithm is set by browsers and hardware authenticators).",
		}, true
	}

	if strings.Contains(lower, "api.storekit.itunes.apple.com") ||
		strings.Contains(lower, "api.push.apple.com") ||
		strings.Contains(lower, "androidpublisher") ||
		strings.Contains(lower, "playintegrity") ||
		strings.Contains(lowerRel, "internal-app-sharing") {
		return vendorMatch{
			name:   "App Store / Play API",
			detail: "Apple/Google store API authentication (endpoint dictates the signing algorithm).",
		}, true
	}

	return vendorMatch{}, false
}
