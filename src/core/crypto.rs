//! Audited crypto helpers.
//!
//! All HMAC construction and all constant-time comparison live here so the
//! security guarantees are implemented once (`spec.md` §4). Providers must not
//! call `hmac`/`sha2`/`sha1`/`subtle` directly; they call these helpers. The
//! canonical signature-header decoding (and its one error mapping) lives here
//! too, so every provider that shares that shape reaches one audited copy.

#![deny(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

#[cfg(feature = "sendgrid")]
use p256::ecdsa::signature::hazmat::PrehashVerifier;
#[cfg(feature = "sendgrid")]
use p256::ecdsa::{Signature as EcdsaSignature, VerifyingKey as EcdsaVerifyingKey};
#[cfg(feature = "sendgrid")]
use p256::pkcs8::DecodePublicKey;

use crate::core::error::VerifyError;
#[cfg(feature = "paypal")]
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
// Aliased: `p256` and the crate's own `sha2`/`ed25519_dalek` already import
// `DecodePublicKey`, `Sha256`, and `Verifier`, which collide here. `rsa`
// re-exports `sha2` 0.10 (its own digest major), not this crate's `sha2` 0.11,
// so the RSA helpers must use the rsa-flavoured hasher.
#[cfg(feature = "paypal")]
use rsa::RsaPublicKey;
#[cfg(feature = "paypal")]
use rsa::pkcs8::DecodePublicKey as RsaDecodePublicKey;
#[cfg(feature = "paypal")]
use rsa::sha2::Sha256 as RsaSha256;
#[cfg(feature = "paypal")]
use rsa::signature::Verifier as RsaSignatureVerifier;
#[cfg(feature = "paypal")]
use rsa::traits::PublicKeyParts as RsaPublicKeyParts;

type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;
type HmacSha512 = Hmac<Sha512>;

/// Ed25519 public-key length in bytes (compressed Edwards point).
const ED25519_KEY_LEN: usize = 32;

/// Ed25519 signature length in bytes (`R` || `S`).
const ED25519_SIG_LEN: usize = 64;

fn hmac_sha256_matches<F>(key: &[u8], signed_string: &[u8], compare: F) -> bool
where
    F: FnOnce(&[u8]) -> bool,
{
    let mut mac = match HmacSha256::new_from_slice(key) {
        Ok(mac) => mac,
        Err(_) => return false,
    };
    mac.update(signed_string);
    let expected = mac.finalize().into_bytes();
    compare(expected.as_slice())
}

/// Verifies `provided_signature` against HMAC-SHA256(`key`, `signed_string`)
/// using a constant-time comparison.
///
/// Fails closed: if key construction fails (cannot happen for HMAC, which
/// accepts arbitrary-length keys, but the API returns `Result`) this returns
/// `false`.
///
/// "Constant-time" here covers candidates *of the digest's length*, which is
/// what [`subtle::ConstantTimeEq`]'s slice implementation promises — it
/// short-circuits when the two slices have different lengths, so a
/// wrong-length `provided_signature` is rejected without a byte-by-byte
/// comparison at all. That branch is over a public value (the length of the
/// caller's own signature, which the caller already knows and which an
/// attacker chooses freely) and never over the key or the expected digest,
/// so it leaks nothing secret. It is also the reason no caller of these
/// helpers should pre-check the length with `==` and treat that as an
/// equivalent comparison: the short-circuit is inside `subtle`, not something
/// to re-implement.
#[must_use]
pub(crate) fn verify_hmac_sha256(
    key: &[u8],
    signed_string: &[u8],
    provided_signature: &[u8],
) -> bool {
    hmac_sha256_matches(key, signed_string, |expected| {
        bool::from(expected.ct_eq(provided_signature))
    })
}

/// Verifies `provided_signatures` — any number of candidate signatures — against
/// HMAC-SHA256(`key`, `signed_string`), returning `true` if **any** of them
/// matches.
///
/// This exists for the multi-candidate schemes (`spec.md` §4.1): Stripe,
/// Paddle, PagerDuty, Mux, Tailscale, and Standard Webhooks accept a delivery
/// when any one of several candidates packed into a single header value
/// matches, and Box accepts one when either of its two signature headers
/// matches. The rotation list's separator is each provider's own — Stripe,
/// PagerDuty, Mux, and Tailscale split on `,`, Paddle on `;`, Standard Webhooks
/// on ` ` — and the helper deliberately does not care which, because the caller
/// splits and this only compares. Those candidates all cover the *same* key
/// over the *same* signed string, so the HMAC is computed once and every
/// candidate is compared against that one digest — never one HMAC per
/// candidate. Calling [`verify_hmac_sha256`] in a loop instead would multiply
/// the per-delivery HMAC work by the candidate count, all of it attacker-
/// reachable.
///
/// The comparison keeps [`verify_hmac_sha256`]'s guarantees: constant-time for
/// each candidate of the digest's length, no early exit (the accumulator is
/// OR-ed across the whole iterator), and `false` — not an error — if key
/// construction fails or the candidate list is empty. A wrong-length candidate
/// compares unequal without a byte-by-byte comparison, which leaks nothing
/// secret.
#[must_use]
pub(crate) fn verify_hmac_sha256_any<'a, I>(
    key: &[u8],
    signed_string: &[u8],
    provided_signatures: I,
) -> bool
where
    I: IntoIterator<Item = &'a [u8]>,
{
    hmac_sha256_matches(key, signed_string, move |expected| {
        let mut matched = false;
        for signature in provided_signatures {
            matched |= bool::from(expected.ct_eq(signature));
        }
        matched
    })
}

/// Verifies `provided_signature` against HMAC-SHA1(`key`, `signed_string`)
/// using a constant-time comparison.
///
/// Same guarantees as [`verify_hmac_sha256`]. Used by the Twilio, Vercel,
/// Intercom, Expo, and Mandrill schemes — the five built-in providers whose
/// scheme mandates HMAC-SHA1 (`spec.md` §3) — and by [`crate::CustomScheme`]
/// (`spec.md` §2.2), whose `HashAlg::Sha1` option covers long-tail senders
/// that still standardize on SHA-1 HMACs. `spec.md` §3 records why the scheme
/// is kept rather than rejected: HMAC is keyed with the shared secret, so
/// SHA-1's collision attacks do not apply. Twilio's docs make that argument
/// first, and Intercom, Expo, and Mandrill repeat it.
///
/// Every provider that reaches for this helper is named above, and
/// `verify_hmac_sha1_doc_names_every_provider_that_calls_it`
/// (`src/providers/mod.rs`) fails CI when a provider calls it without being
/// named. It cannot catch the reverse — a name left behind by a provider that
/// stopped calling the helper.
#[must_use]
pub(crate) fn verify_hmac_sha1(
    key: &[u8],
    signed_string: &[u8],
    provided_signature: &[u8],
) -> bool {
    let mut mac = match HmacSha1::new_from_slice(key) {
        Ok(mac) => mac,
        Err(_) => return false,
    };
    mac.update(signed_string);
    let expected = mac.finalize().into_bytes();
    expected.as_slice().ct_eq(provided_signature).into()
}

/// Verifies `provided_signature` against HMAC-SHA512(`key`, `signed_string`)
/// using a constant-time comparison.
///
/// Same guarantees as [`verify_hmac_sha256`]. Used by [`crate::CustomScheme`]
/// (`spec.md` §2.2), whose `HashAlg::Sha512` option covers long-tail senders
/// standardizing on SHA-512 HMACs, and by `Provider::Paystack`, the only
/// built-in provider whose scheme mandates HMAC-SHA512 (`spec.md` §3).
#[must_use]
pub(crate) fn verify_hmac_sha512(
    key: &[u8],
    signed_string: &[u8],
    provided_signature: &[u8],
) -> bool {
    let mut mac = match HmacSha512::new_from_slice(key) {
        Ok(mac) => mac,
        Err(_) => return false,
    };
    mac.update(signed_string);
    let expected = mac.finalize().into_bytes();
    expected.as_slice().ct_eq(provided_signature).into()
}

/// The wire encoding a provider's single signature header value uses.
///
/// This is deliberately only the two encodings the crate's canonical
/// single-signature parsers share; a provider with a different wire shape (a
/// caller-configured prefix, a comma- or space-separated rotation list, or a
/// scheme that does not pin a digest length) keeps its own parser rather than
/// forcing this one to model it. A *fixed* `sha256=`/`sha1=`/`v0=` prefix **is**
/// modelled, by [`decode_prefixed_signature`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureEncoding {
    /// Hex bytes, as `hex::decode` accepts (either letter case).
    Hex,
    /// Standard-alphabet (`+`/`/`) base64 **with** padding, which is what every
    /// provider using this encoding documents.
    Base64,
}

/// Optional overrides for the two value-derived `reason` strings
/// [`decode_signature_with_reasons`] reports.
///
/// The canonical wording (`None` on both axes) is what almost every provider
/// uses. A provider keeps an override at its call site when its observable
/// error payload genuinely differs without changing the error *variant*:
///
/// - a signature parsed out of a `key=value` header is a *field value*, so an
///   empty one is `"signature value is empty"` rather than the whole-header
///   `"header is empty"`;
/// - a couple of providers word a non-hex value as `"signature is not valid
///   hex"` instead of the canonical `"signature is not valid hexadecimal"`.
///
/// Carrying the strings verbatim at the call site keeps this de-duplication
/// behavior-preserving (`spec.md` §2.1): only the parsing logic moves, not the
/// messages.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SignatureReasonOverrides {
    /// `reason` for an empty value; defaults to `"header is empty"`.
    pub(crate) empty: Option<&'static str>,
    /// `reason` for a value that fails the selected encoding; defaults to the
    /// canonical wording for that encoding.
    pub(crate) invalid_encoding: Option<&'static str>,
}

/// Decodes a provider signature header value of the crate's canonical
/// single-signature shape, with the one error mapping every such provider
/// shares: an empty value is [`VerifyError::MalformedHeader`] ("header is
/// empty"), and a value that does not decode or does not decode to exactly
/// `expected_len` bytes is [`VerifyError::BadEncoding`] (`spec.md` §2.1).
///
/// The error mapping — not the crypto — is the thing being de-duplicated here:
/// before this helper, ~30 provider modules hand-wrote this exact sequence, so
/// any future change to the `reason` wording or to which variant an
/// encoding/length failure maps to had to be applied to every copy. Keeping it
/// in the audited module alongside the `verify_hmac_*` helpers is the same
/// single-source rationale those helpers document (`AGENTS.md` §4).
///
/// The wrong-length `reason` is chosen from `expected_len` by
/// [`signature_length_reason`], so a provider cannot accidentally borrow
/// another digest size's wording. A fixed `sha256=`/`sha1=`/`v0=` prefix is
/// modelled by [`decode_prefixed_signature`]; a provider whose header is a
/// rotation list or otherwise not one bare or prefixed digest keeps its own
/// parser — this is not "one parser to rule them all". Providers whose two
/// value-derived messages differ keep those messages at the call site via
/// [`decode_signature_with_reasons`].
pub(crate) fn decode_signature(
    header: &'static str,
    value: &str,
    encoding: SignatureEncoding,
    expected_len: usize,
) -> Result<alloc::vec::Vec<u8>, VerifyError> {
    decode_signature_with_reasons(
        header,
        value,
        encoding,
        expected_len,
        SignatureReasonOverrides::default(),
    )
}

/// [`decode_signature`], with the two value-derived `reason` strings
/// optionally overridden.
///
/// The error *variant* mapping — empty → `MalformedHeader`, decode/length
/// failure → `BadEncoding` — is identical; only the human-readable `reason`
/// can change. Keeping the parse in one place means the length and encoding
/// checks still cannot drift between the providers that override wording.
pub(crate) fn decode_signature_with_reasons(
    header: &'static str,
    value: &str,
    encoding: SignatureEncoding,
    expected_len: usize,
    overrides: SignatureReasonOverrides,
) -> Result<alloc::vec::Vec<u8>, VerifyError> {
    if value.is_empty() {
        return Err(VerifyError::MalformedHeader {
            header,
            reason: overrides.empty.unwrap_or("header is empty"),
        });
    }

    let bytes = match encoding {
        SignatureEncoding::Hex => hex::decode(value).map_err(|_| VerifyError::BadEncoding {
            reason: overrides
                .invalid_encoding
                .unwrap_or("signature is not valid hexadecimal"),
        })?,
        SignatureEncoding::Base64 => base64::engine::general_purpose::STANDARD
            .decode(value)
            .map_err(|_| VerifyError::BadEncoding {
                reason: overrides
                    .invalid_encoding
                    .unwrap_or("signature is not valid standard base64"),
            })?,
    };

    if bytes.len() != expected_len {
        return Err(VerifyError::BadEncoding {
            reason: signature_length_reason(expected_len),
        });
    }

    Ok(bytes)
}

/// The static [`VerifyError::BadEncoding`] `reason` for a signature that did
/// not decode to `expected_len` bytes.
///
/// The three HMAC digest sizes this crate's canonical parsers pin are named
/// exactly as they were before the mapping moved here; any other expected
/// length gets a generic wording, so a new provider cannot silently reuse a
/// message that names the wrong size.
fn signature_length_reason(expected_len: usize) -> &'static str {
    match expected_len {
        20 => "signature does not decode to 20 bytes",
        32 => "signature does not decode to 32 bytes",
        64 => "signature does not decode to 64 bytes",
        _ => "signature does not decode to the expected number of bytes",
    }
}

/// The wire shape of a **prefixed** single-signature header value: a mandatory
/// scheme prefix (`sha256=`, `sha1=`, `v0=`, …) followed by exactly one encoded
/// digest.
///
/// The two prefix-specific `reason` strings are carried verbatim rather than
/// derived from `prefix`, because the crate's prefixed providers do not agree
/// on one wording: the GitHub/Meta family reports
/// `missing `sha256=` prefix`, while the Slack/Twitch/Zoom family reports
/// `signature must start with the documented `v0=` scheme prefix`. Keeping
/// each provider's wording at its call site makes this de-duplication
/// behavior-preserving (`spec.md` §2.1).
#[derive(Debug, Clone, Copy)]
pub(crate) struct PrefixedSignature {
    /// The mandatory literal prefix, including its separator (e.g. `sha256=`).
    pub(crate) prefix: &'static str,
    /// `reason` for a value that does not begin with [`Self::prefix`].
    pub(crate) missing_prefix_reason: &'static str,
    /// `reason` for a value that is [`Self::prefix`] with nothing after it.
    pub(crate) empty_after_prefix_reason: &'static str,
    /// Encoding of the digest bytes that follow the prefix.
    pub(crate) encoding: SignatureEncoding,
    /// Exact decoded length the digest must have.
    pub(crate) expected_len: usize,
}

/// Decodes a prefixed single-signature header value (`sha256=<hex>`,
/// `v0=<base64>`, …) with the same error mapping as [`decode_signature`], plus
/// the two prefix-specific diagnoses named in `shape`.
///
/// The value must not be empty (`"header is empty"`), must begin with
/// `shape.prefix`, and must carry at least one byte after it; the remainder is
/// then handed to [`decode_signature`], so the encoding/length mapping lives in
/// exactly one place. A provider whose header is a rotation list or otherwise
/// not `prefix + single digest` keeps its own parser.
pub(crate) fn decode_prefixed_signature(
    header: &'static str,
    value: &str,
    shape: PrefixedSignature,
) -> Result<alloc::vec::Vec<u8>, VerifyError> {
    if value.is_empty() {
        return Err(VerifyError::MalformedHeader {
            header,
            reason: "header is empty",
        });
    }

    // `get(..len)` instead of slicing: a multibyte character straddling the
    // prefix boundary must yield an error, never a panic (attacker-controlled).
    let encoded = match value.get(..shape.prefix.len()) {
        Some(prefix) if prefix == shape.prefix => &value[shape.prefix.len()..],
        _ => {
            return Err(VerifyError::MalformedHeader {
                header,
                reason: shape.missing_prefix_reason,
            });
        }
    };

    if encoded.is_empty() {
        return Err(VerifyError::MalformedHeader {
            header,
            reason: shape.empty_after_prefix_reason,
        });
    }

    decode_signature(header, encoded, shape.encoding, shape.expected_len)
}

/// Computes the lowercase hex SHA-256 digest of `bytes`.
///
/// Used by Ripple's scheme (`spec.md` §3), which signs
/// `{timestamp}.<sha256_hex(body)>` — a **plain digest** of the raw body,
/// folded into the HMAC input — rather than an HMAC of the body directly.
/// Hashes exactly the `raw_body` bytes the provider passes, untouched
/// (`spec.md` §4). Providers must call this helper instead of reaching for
/// `sha2` directly, keeping all digest construction in the audited module.
#[must_use]
pub(crate) fn sha256_hexdigest(bytes: &[u8]) -> alloc::string::String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Verifies `raw_body`'s plain SHA-256 digest against `expected_digest` using a
/// constant-time comparison.
///
/// This is **not** an HMAC and takes no key. Twilio's JSON-body variant
/// (`spec.md` §3) signs the URL alone and commits to the body out of band, via
/// a `bodySHA256` query parameter carrying the body's SHA-256 hex digest; a
/// provider must check that commitment, and cannot do so with
/// [`sha256_hexdigest`] plus `==`. Providers must call this helper instead of
/// reaching for `sha2` directly, keeping the digest construction and the
/// constant-time comparison in the audited module.
///
/// `expected_digest` is compared as raw bytes, so a caller that hex-decodes
/// the provider's parameter turns a length or non-hex failure into `false`
/// rather than a panic.
#[must_use]
pub(crate) fn verify_sha256_digest(raw_body: &[u8], expected_digest: &[u8]) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(raw_body);
    let expected = hasher.finalize();
    expected.as_slice().ct_eq(expected_digest).into()
}

/// Verifies `provided_signature` against the plain SHA-256 digest of the
/// concatenation `key || raw_body` — the UTF-8 bytes of a secret key
/// immediately followed by the raw body, no separator — using a constant-time
/// comparison.
///
/// This is **not** an HMAC. Recharge's scheme (`spec.md` §3) hashes a bare
/// `client_secret ++ body` concatenation with SHA-256 despite the header being
/// named `X-Recharge-Hmac-Sha256`; the four reference recipes in Recharge's
/// own docs (`echo -n secret body | openssl dgst -sha256`, the Python
/// `hashlib` snippet, the PHP `hash('sha256', secret.body)` snippet, and the
/// Ruby `Digest::SHA256.hexdigest(secret + body)` snippet) all confirm the
/// plain construction. Providers must call this helper instead of reaching
/// for `sha2` directly, keeping the digest construction and the
/// constant-time comparison in the audited module.
#[must_use]
pub(crate) fn verify_sha256_prepended_key(
    key: &[u8],
    raw_body: &[u8],
    provided_signature: &[u8],
) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(raw_body);
    let expected = hasher.finalize();
    expected.as_slice().ct_eq(provided_signature).into()
}

/// Verifies an Ed25519 `signature` over `message` against a 32-byte
/// compressed Edwards public key.
///
/// Used for Discord's Ed25519 scheme, where the [`Secret`](crate::Secret)
/// holds a *public* key. Fails closed: malformed keys/signatures (wrong
/// length, undecodable point, non-canonical `S`) verify as `false` rather
/// than erroring; callers that need to distinguish operator misconfiguration
/// (bad configured key) from forged input decode/length-check their inputs
/// before calling this.
///
/// Verification is **strict**: a low-order (weak) public key and a low-order
/// `R` are both rejected, because dalek's default `verify` accepts either and
/// a weak key makes the scheme forgeable outright. `VerifyingKey::from_bytes`
/// only checks that the bytes decompress to a point (ZIP-215), and the
/// all-zero key does decompress — to a point of order 4 — so without the
/// strict path a single fixed, publicly known 64-byte signature verifies
/// under an attacker-chosen key for any message. A real keypair is neither
/// weak nor has a small-order `R` with overwhelming probability, so nothing a
/// genuine sender produces is rejected; see `spec.md` §4.8 for why the
/// weak-key case is also an *operator* error and is classified as such
/// before it reaches this function.
///
/// Curve arithmetic inside `ed25519-dalek` is constant-time with respect to
/// secret-dependent data; signature bytes and messages are public inputs by
/// construction of the scheme.
#[must_use]
pub(crate) fn verify_ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let key_bytes = match <[u8; ED25519_KEY_LEN]>::try_from(public_key) {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    let verifying_key = match VerifyingKey::from_bytes(&key_bytes) {
        Ok(key) => key,
        // A public key that fails point decompression is malformed
        // configuration; treat it like any other unusable key.
        Err(_) => return false,
    };
    if signature.len() != ED25519_SIG_LEN {
        // Length is public information; branching on it leaks nothing secret.
        return false;
    }
    match Signature::from_slice(signature) {
        // `verify_strict`, not `verify`: dalek's `verify` is the non-strict
        // equation `[-k]A + [s]B == R` with no cofactor clearing, so it
        // accepts a low-order `A` outright. Strict additionally rejects a
        // low-order `R` — unreachable-by-forgery for a prime-order `A` (see
        // the doc block), kept because it costs one decompress.
        Ok(sig) => verifying_key.verify_strict(message, &sig).is_ok(),
        Err(_) => false,
    }
}

/// Whether `key` is a non-empty slice in which **every** byte is NUL.
///
/// This is the decoded-key half of the `spec.md` §4.7 unusable-key rule. RFC
/// 2104 zero-pads any key shorter than the block size before keying, so a key
/// of nothing but NUL bytes is not merely weak — it *is* the empty key, and
/// produces the empty key's publicly computable MAC. Nothing has to be
/// guessed: the forgery is the one such a deployment accepts.
///
/// The entry-point guard (`providers::unusable_secret_reason`) applies the same
/// rule to the **raw** `Secret` string, which is the same thing only for the
/// providers that use the secret's bytes as key material verbatim. A provider
/// that hex- or base64-decodes the secret into HMAC key material first (Adyen,
/// Ripple, Standard Webhooks) has to re-apply it to the **decoded** bytes,
/// because those are what gets padded — a secret of `"0000"` is not all-NUL
/// text but decodes to an all-NUL key. This helper is the shared form of that
/// second check, so the audited key-derivation sites all use one definition.
///
/// "HMAC key material" is the load-bearing qualifier: Discord also hex-decodes
/// its secret, but into an Ed25519 *public key*, which nothing is keyed with
/// and which RFC 2104's padding has no bearing on. Its degenerate shape — an
/// all-NUL 32-byte key, i.e. a point of order 4 — is a valid compressed point
/// and is caught by `spec.md` §4.8's low-order check instead.
///
/// Empty is deliberately **not** all-NUL: `[].iter().all(..)` is vacuously
/// true, which would collapse the two shapes into one and lose the distinct
/// `reason` operators rely on. Every call site already rejects a decoded-empty
/// key with its own wording first, so returning `false` here leaves that
/// classification untouched.
///
/// "Entirely" is load-bearing, for the same reason it is in §4.7: a key that
/// merely *contains* a NUL (`"hunter2\0"`) is legitimate material and is used
/// exactly as configured, and nothing is trimmed before keying.
#[must_use]
pub(crate) fn is_all_nul_key(key: &[u8]) -> bool {
    !key.is_empty() && key.iter().all(|&byte| byte == 0)
}

#[cfg(feature = "sendgrid")]
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EcdsaP256Check {
    /// The signature is valid for `message` under the given public key.
    Verified,
    /// The public key bytes are not a parseable ECDSA P-256
    /// `SubjectPublicKeyInfo` (operator configuration issue).
    BadKey,
    /// The signature bytes are not parseable ECDSA DER (wire-encoding issue).
    BadSignature,
    /// The key and signature parse, but the signature does not match.
    Mismatch,
}

/// Verifies an ECDSA P-256 signature over the **pre-hashed** digest of
/// `message` against an SPKI `SubjectPublicKeyInfo` public key (SendGrid).
///
/// The signed-string construction is provider-specific (SendGrid signs the
/// SHA-256 digest of `{timestamp}{raw_body}`); this helper takes the already
/// assembled `message` and hashes it with SHA-256 internally — the digest
/// then being what ECDSA operatively verifies, exactly matching the wire
/// scheme (`spec.md` §3).
///
/// Returns a tri-state so providers can classify configuration errors
/// (`BadKey` → `InvalidSecret`) and wire-encoding errors (`BadSignature` →
/// `BadEncoding`) distinctly from a forgery (`Mismatch` →
/// `SignatureMismatch`). Like [`verify_ed25519`], parsing fails closed to a
/// check result rather than panicking on attacker-controlled or
/// operator-controlled input.
#[cfg(feature = "sendgrid")]
pub(crate) fn check_ecdsa_p256(
    verifying_key_spki: &[u8],
    message: &[u8],
    signature_der: &[u8],
) -> EcdsaP256Check {
    let verifying_key = match EcdsaVerifyingKey::from_public_key_der(verifying_key_spki) {
        Ok(key) => key,
        Err(_) => return EcdsaP256Check::BadKey,
    };
    let signature = match EcdsaSignature::from_der(signature_der) {
        Ok(sig) => sig,
        Err(_) => return EcdsaP256Check::BadSignature,
    };

    let mut hasher = Sha256::new();
    hasher.update(message);
    let digest = hasher.finalize();

    if verifying_key.verify_prehash(&digest, &signature).is_err() {
        return EcdsaP256Check::Mismatch;
    }
    EcdsaP256Check::Verified
}

/// dudect-style statistical timing assertion on the comparison step
/// (`spec.md` §5.7).
///
/// Interleaves two classes of *unequal* inputs — one differing from the
/// expected digest at its first byte, the other at its last byte — and times
/// the exact `subtle::ConstantTimeEq` slice comparison the HMAC helpers use
/// (a 32-byte expected digest against attacker-controlled bytes, precisely
/// the real-world leakage surface). A constant-time comparison must show no
/// statistically significant difference between the classes (Welch's
/// t-statistic near 0); a naive byte comparison that early-exits on the first
/// differing byte leaks a large, reliably detectable signal, because the
/// first-byte-diff class compares one byte while the last-byte-diff class
/// scans all 32.
///
/// The t-threshold of 10 is dudect's conventional leak bound and sits ~10x
/// above the observed noise floor for `subtle` (|t| ~ 1); a naive comparison
/// produces |t| in the hundreds, so the margin is deliberate.
///
/// `#[ignore]`d on purpose (`spec.md` §5.7): timing tests are inherently noisy
/// on shared runners, so CI runs this in release mode as an informational,
/// non-blocking job rather than gating the build on it. Run it locally with:
///
/// ```text
/// cargo test --release --all-features -- constant_time_comparison --ignored
/// ```
#[cfg(all(test, feature = "std"))]
#[test]
#[ignore]
fn constant_time_comparison() {
    use std::hint::black_box;
    use std::time::Instant;

    // 32 bytes = HMAC-SHA256's digest size, the most common scheme.
    const EXPECTED: [u8; 32] = [0xAB; 32];
    // Interleaving the two classes back-to-back cancels drift and cache
    // effects: the only systematic difference left is input-dependence in the
    // comparison itself.
    const TRIALS: usize = 100_000;
    const LEAK_T_STAT: f64 = 10.0;

    let diff_first = {
        let mut v = EXPECTED;
        v[0] ^= 0x01;
        v
    };
    let diff_last = {
        let mut v = EXPECTED;
        v[31] ^= 0x01;
        v
    };

    let mut class_first = vec![0u128; TRIALS];
    let mut class_last = vec![0u128; TRIALS];
    for i in 0..TRIALS {
        // The crate's exact comparison step (e.g. `verify_hmac_sha256`):
        // `expected.as_slice().ct_eq(provided).into()`. The result goes to
        // `black_box` so the optimizer cannot drop the computation.
        let t0 = Instant::now();
        let first = black_box(bool::from(EXPECTED.as_slice().ct_eq(&diff_first)));
        let t0 = t0.elapsed().as_nanos();

        let t1 = Instant::now();
        let last = black_box(bool::from(EXPECTED.as_slice().ct_eq(&diff_last)));
        let t1 = t1.elapsed().as_nanos();

        class_first[i] = t0;
        class_last[i] = t1;
        // Keep the results live; identical for both classes (both are
        // mismatches), so this cannot skew the classes against each other.
        black_box((first, last));
    }

    let mean_of = |samples: &[u128]| 0.0f64 + samples.iter().sum::<u128>() as f64 / TRIALS as f64;
    let variance_of = |samples: &[u128], mean: f64| {
        samples
            .iter()
            .map(|t| {
                let delta = *t as f64 - mean;
                delta * delta
            })
            .sum::<f64>()
            / (TRIALS - 1) as f64
    };

    let mean_first = mean_of(&class_first);
    let mean_last = mean_of(&class_last);
    let variance_first = variance_of(&class_first, mean_first);
    let variance_last = variance_of(&class_last, mean_last);

    // Welch's t-statistic for the difference of two means.
    let t_stat = (mean_first - mean_last)
        / (variance_first / TRIALS as f64 + variance_last / TRIALS as f64).sqrt();

    assert!(
        t_stat.abs() <= LEAK_T_STAT,
        "signature comparison shows input-dependent timing (|t| = {t_stat:.1}); \
         a naive/early-exit comparison (or miscompiled constant-time code) has \
         replaced `subtle::ConstantTimeEq` (spec.md §4.1)",
    );
}

/// CRC-32 (IEEE 802.3 / zlib polynomial) of the raw body bytes, matching the
/// checksum PayPal's signed-string construction incorporates (`spec.md` §3).
///
/// Only the raw bytes are hashed — never a re-serialized/re-encoded version
/// (`spec.md` §4): the caller passes `raw_body` through untouched.
#[cfg(feature = "paypal")]
#[must_use]
pub(crate) fn crc32_body(raw_body: &[u8]) -> u32 {
    crc32fast::hash(raw_body)
}

/// Extracts the RSA public key embedded in a DER- or PEM-encoded X.509
/// certificate.
///
/// Only the embedded public key is read; no chain validation, hostname
/// checking, or network fetch is performed (`spec.md` §7 — trust decisions on
/// the certificate are the caller's). Fails closed with
/// [`VerifyError::InvalidSecret`] when the input is not a parseable
/// certificate or does not carry an RSA public key.
#[cfg(feature = "paypal")]
pub(crate) fn extract_rsa_pubkey_from_x509(cert_bytes: &[u8]) -> Result<RsaPublicKey, VerifyError> {
    let invalid = || VerifyError::InvalidSecret {
        reason: "certificate is not a valid X.509 certificate",
    };

    // The certificate (and its DER-contained SPKI raw bytes) is a borrowed
    // view into the input; copy the SPKI out before any owned parser result
    // goes out of scope.
    let subject_spki: alloc::vec::Vec<u8> = if let Ok(x509) =
        x509_parser::parse_x509_certificate(cert_bytes)
    {
        // DER-encoded certificate. Fail closed on trailing garbage so a
        // concatenated/mislabelled buffer is not silently accepted.
        if !x509.0.is_empty() {
            return Err(invalid());
        }
        x509.1.public_key().raw.to_vec()
    } else if let Ok(pem) = x509_parser::pem::parse_x509_pem(cert_bytes) {
        // PEM-encoded certificate; only an exact `CERTIFICATE` block is valid
        // material for this scheme, and trailing whitespace is all that may
        // follow it in the file.
        if pem.1.label != "CERTIFICATE" {
            return Err(invalid());
        }
        if !pem.0.iter().all(u8::is_ascii_whitespace) {
            return Err(invalid());
        }
        let x509 = x509_parser::parse_x509_certificate(&pem.1.contents).map_err(|_| invalid())?;
        if !x509.0.is_empty() {
            return Err(invalid());
        }
        x509.1.public_key().raw.to_vec()
    } else {
        return Err(invalid());
    };

    // Parse the SPKI into an RSA key; a certificate that is not RSA (or not a
    // valid key) is operator misconfiguration, not an attack signal.
    RsaPublicKey::from_public_key_der(&subject_spki).map_err(|_| VerifyError::InvalidSecret {
        reason: "certificate does not contain an RSA public key",
    })
}

/// Outcome of an RSASSA-PKCS1-v1_5 SHA-256 signature check, so providers can
/// classify configuration errors and wire-encoding errors distinctly from a
/// forgery (mirroring [`EcdsaP256Check`]).
#[cfg(feature = "paypal")]
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RsaSha256Check {
    /// The signature is valid for `message` under the given public key.
    Verified,
    /// The signature bytes are not a valid RSASSA-PKCS1-v1_5 signature of the
    /// right length for the key.
    BadSignature,
    /// The signature parses but does not match `message`.
    Mismatch,
}

/// Verifies an RSASSA-PKCS1-v1_5 SHA-256 signature (PayPal's
/// `SHA256withRSA`, `spec.md` §3) over `message` against the given RSA public
/// key.
///
/// Generates the full PKCS#1 v1.5 DigestInfo prefix internally from the
/// SHA-256 OID — nothing provider-specific about the padding is left to the
/// caller. Parsing fails closed to a check result rather than panicking on
/// attacker- or operator-controlled input.
#[cfg(feature = "paypal")]
pub(crate) fn check_rsa_pkcs1v15_sha256(
    public_key: &RsaPublicKey,
    message: &[u8],
    signature: &[u8],
) -> RsaSha256Check {
    // RSASSA-PKCS1-v1_5 signatures are exactly `k` bytes for a modulus of `k`
    // bytes. `rsa`'s opaque signature type happily wraps any byte slice, so the
    // length gate is checked here to classify out-of-range wire input as a
    // decoding problem rather than a plain mismatch (mirrors ECDSA's strict
    // DER parse).
    if signature.len() != RsaPublicKeyParts::size(public_key) {
        return RsaSha256Check::BadSignature;
    }
    let verifying_key = RsaVerifyingKey::<RsaSha256>::new(public_key.clone());
    let signature = match RsaSignature::try_from(signature) {
        Ok(sig) => sig,
        Err(_) => return RsaSha256Check::BadSignature,
    };
    if RsaSignatureVerifier::verify(&verifying_key, message, &signature).is_err() {
        return RsaSha256Check::Mismatch;
    }
    RsaSha256Check::Verified
}

#[cfg(test)]
mod tests {
    use super::{
        ED25519_KEY_LEN, ED25519_SIG_LEN, PrefixedSignature, SignatureEncoding,
        SignatureReasonOverrides, decode_prefixed_signature, decode_signature,
        decode_signature_with_reasons, is_all_nul_key, signature_length_reason, verify_ed25519,
        verify_hmac_sha1, verify_hmac_sha256, verify_hmac_sha256_any, verify_hmac_sha512,
    };
    use crate::core::error::VerifyError;
    #[cfg(not(feature = "std"))]
    use crate::test_helpers::*;

    /// Decodes a hardcoded vector; keeps the crate-wide
    /// `clippy::unwrap_used`/`expect_used` denials intact in tests too.
    fn decode(vector: &str) -> Vec<u8> {
        match hex::decode(vector) {
            Ok(bytes) => bytes,
            Err(_) => panic!("hardcoded test vectors must be valid hex"),
        }
    }

    #[test]
    fn all_nul_key_predicate_is_exclusive_to_all_nul() {
        // The positive side: any non-empty run of zero bytes, at and past the
        // SHA-256 block size (the entry point already pins the "longer than
        // the block still gets rejected" choice, so both must be `true` here).
        for len in [1_usize, 2, 32, 64, 65] {
            assert!(is_all_nul_key(&vec![0_u8; len]), "length {len}");
        }

        // Empty is *not* all-NUL: `[].iter().all(..)` is vacuously true, so
        // without the `!is_empty()` guard this would report `true` and every
        // call site's decoded-empty branch would become unreachable, losing
        // the distinct `reason` operators rely on. Each call site rejects
        // empty first, so this only has to not *claim* the all-NUL shape.
        assert!(!is_all_nul_key(&[]));

        // The permissive direction: one non-NUL byte anywhere makes the key
        // legitimate material, which must be used exactly as configured.
        for key in [
            &[1_u8][..],
            &[0_u8, 1][..],
            &[1, 0][..],
            &[0, 0, 1, 0][..],
            b"\0\0hunter2\0",
        ] {
            assert!(!is_all_nul_key(key), "key: {key:?}");
        }
    }

    #[test]
    fn matches_known_vector() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?"
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        let sig = decode("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assert!(verify_hmac_sha256(key, data, &sig));
    }

    #[test]
    fn hmac_sha256_any_checks_every_candidate() {
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        let signature = decode("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        let wrong = [0_u8; 32];
        let candidates = [&wrong[..], signature.as_slice(), &wrong[..]];
        let mut visits = 0;

        let matched = verify_hmac_sha256_any(
            key,
            data,
            candidates.iter().copied().inspect(|_| visits += 1),
        );
        assert!(matched);
        assert_eq!(visits, candidates.len());

        let mut flipped = signature.clone();
        flipped[0] ^= 1;
        assert!(!verify_hmac_sha256_any(
            key,
            data,
            [&wrong[..], flipped.as_slice()],
        ));
        assert!(!verify_hmac_sha256_any(
            key,
            data,
            core::iter::empty::<&[u8]>(),
        ));
    }

    /// Pins the length-mismatch behavior the comparison docs describe for
    /// every helper in this module: a `subtle::ConstantTimeEq` slice
    /// comparison short-circuits on unequal lengths, so a wrong-length
    /// candidate is rejected outright rather than compared byte by byte. The
    /// docs must never claim the comparison is constant-time *across* that
    /// branch — it is constant-time for candidates of the digest's length,
    /// and the short-circuit is over a public value.
    ///
    /// The multi-candidate list is where a wrong-length entry is realistic:
    /// a rotation list can carry a truncated or unencoded entry next to a
    /// genuine signature, and a short-circuited helper that `return`ed on the
    /// first candidate would drop the match that follows it.
    #[test]
    fn hmac_sha256_any_rejects_a_wrong_length_candidate() {
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        let signature = decode("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        let short = &signature[..31];
        let mut long = signature.clone();
        long.push(0);

        // Sole candidate: wrong length either way is a mismatch.
        assert!(!verify_hmac_sha256_any(key, data, [short]));
        assert!(!verify_hmac_sha256_any(key, data, [long.as_slice()]));
        // Empty is the degenerate length mismatch, same outcome.
        assert!(!verify_hmac_sha256_any(key, data, [&[][..]]));

        // ... and the whole list is still walked: a wrong-length entry beside
        // a genuine one must not stop the genuine one from matching.
        assert!(verify_hmac_sha256_any(
            key,
            data,
            [short, long.as_slice(), signature.as_slice()],
        ));
        // Same list without the genuine entry is a mismatch, so the pass above
        // is the match and not some "something was well-formed" shortcut.
        assert!(!verify_hmac_sha256_any(key, data, [short, long.as_slice()]));
    }

    #[test]
    fn hmac_sha1_matches_rfc2202_vector() {
        // RFC 2202 test case 2: key "Jefe", data "what do ya want for nothing?"
        let sig = decode("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
        assert!(verify_hmac_sha1(
            b"Jefe",
            b"what do ya want for nothing?",
            &sig
        ));
    }

    #[test]
    fn rejects_tampered_and_wrong_length() {
        let sig = decode("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        let mut flipped = sig.clone();
        flipped[0] ^= 0x01;
        assert!(!verify_hmac_sha256(
            b"Jefe",
            b"what do ya want for nothing?",
            &flipped
        ));
        assert!(!verify_hmac_sha256(
            b"Jefe",
            b"what do ya want for nothing?",
            &sig[..31]
        ));
        assert!(!verify_hmac_sha256(
            b"wrong key",
            b"what do ya want for nothing?",
            &sig
        ));
    }

    #[test]
    fn hmac_sha1_rejects_tampered_and_wrong_length() {
        let sig = decode("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
        let mut flipped = sig.clone();
        flipped[0] ^= 0x01;
        assert!(!verify_hmac_sha1(
            b"Jefe",
            b"what do ya want for nothing?",
            &flipped
        ));
        assert!(!verify_hmac_sha1(
            b"Jefe",
            b"what do ya want for nothing?",
            &sig[..19]
        ));
    }

    #[test]
    fn hmac_sha512_matches_rfc4231_vector() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?"
        let sig = decode(
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        );
        assert!(verify_hmac_sha512(
            b"Jefe",
            b"what do ya want for nothing?",
            &sig
        ));
    }

    #[test]
    fn sha256_hexdigest_matches_known_vector() {
        // Cross-checked with `printf 'abc' | sha256sum` (FIPS 180-4 test case).
        assert_eq!(
            super::sha256_hexdigest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Empty input (the FIPS 180-4 empty-message case) — Ripple's scheme
        // must hash an empty body the same as any other raw-body digest.
        assert_eq!(
            super::sha256_hexdigest(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // Byte-exactness: whitespace and case changes alter the digest.
        assert_ne!(
            super::sha256_hexdigest(b"abc"),
            super::sha256_hexdigest(b"ABC")
        );
        assert_ne!(
            super::sha256_hexdigest(b"abc"),
            super::sha256_hexdigest(b" abc")
        );
    }

    #[test]
    fn sha256_prepended_key_matches_independently_computed_vector() {
        // SHA-256 of the concatenation `key || data` with no separator,
        // cross-checked with `printf 'keydata' | openssl dgst -sha256` and
        // Python `hashlib.sha256(b"key" + b"data")` — the plain-digest
        // construction Recharge's docs mandate despite the `Hmac-Sha256`
        // header name (`spec.md` §3).
        let digest = decode("6b450ccb176c1a99a8f7bf460e92e0e4a4432237c2b8c6a277973c6dfd3bdd6c");
        assert!(super::verify_sha256_prepended_key(b"key", b"data", &digest));

        // Ordering is part of the construction: hashing `data || key` (the
        // key appended instead of prepended) must not verify.
        assert!(!super::verify_sha256_prepended_key(
            b"data", b"key", &digest
        ));

        // A genuine HMAC of the same key/body produces a different digest —
        // pinning that this provider's scheme is sha256(secret || body), not
        // HMAC (Recharge's "gotcha": the header name lies). Value from
        // `printf 'data' | openssl dgst -sha256 -hmac "key"`.
        let hmac = decode("5031fe3d989c6d1537a013fa6e739da23463fdaec3b70137d828e36ace221bd0");
        assert!(!super::verify_sha256_prepended_key(b"key", b"data", &hmac));

        // A wrong-length digest is a mismatch for the same reason every other
        // helper in this module rejects one: `subtle`'s slice `ct_eq`
        // short-circuits on the length, before comparing any bytes. The
        // digest size is public, so that early return leaks nothing.
        assert!(!super::verify_sha256_prepended_key(
            b"key",
            b"data",
            &digest[..31]
        ));
        let mut over_long = digest.clone();
        over_long.push(0);
        assert!(!super::verify_sha256_prepended_key(
            b"key", b"data", &over_long
        ));
    }

    #[test]
    fn hmac_sha512_rejects_tampered_and_wrong_length() {
        let sig = decode(
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        );
        let mut flipped = sig.clone();
        flipped[0] ^= 0x01;
        assert!(!verify_hmac_sha512(
            b"Jefe",
            b"what do ya want for nothing?",
            &flipped
        ));
        assert!(!verify_hmac_sha512(
            b"Jefe",
            b"what do ya want for nothing?",
            &sig[..63]
        ));
    }

    /// The canonical decoder returns the raw bytes for a well-formed hex or
    /// base64 value of exactly the expected length.
    #[test]
    fn decode_signature_accepts_well_formed_values() {
        // 32 zero bytes, hex and standard base64.
        let hex = "00".repeat(32);
        assert_eq!(
            decode_signature("X-Sig", &hex, SignatureEncoding::Hex, 32),
            Ok(vec![0_u8; 32])
        );
        let b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        assert_eq!(
            decode_signature("X-Sig", b64, SignatureEncoding::Base64, 32),
            Ok(vec![0_u8; 32])
        );
    }

    /// The three-way mapping the helper exists to single-source: empty is
    /// `MalformedHeader`, a decode failure is `BadEncoding`, and a wrong
    /// decoded length is `BadEncoding` with the size-specific wording.
    #[test]
    fn decode_signature_preserves_the_canonical_error_mapping() {
        assert_eq!(
            decode_signature("X-Sig", "", SignatureEncoding::Hex, 32),
            Err(VerifyError::MalformedHeader {
                header: "X-Sig",
                reason: "header is empty",
            })
        );
        // Non-hex and non-base64.
        assert_eq!(
            decode_signature("X-Sig", "not hex!", SignatureEncoding::Hex, 32),
            Err(VerifyError::BadEncoding {
                reason: "signature is not valid hexadecimal",
            })
        );
        assert_eq!(
            decode_signature("X-Sig", "not base64!", SignatureEncoding::Base64, 32),
            Err(VerifyError::BadEncoding {
                reason: "signature is not valid standard base64",
            })
        );
        // Well-formed encoding, wrong decoded length.
        let short = "00".repeat(20);
        assert_eq!(
            decode_signature("X-Sig", &short, SignatureEncoding::Hex, 32),
            Err(VerifyError::BadEncoding {
                reason: "signature does not decode to 32 bytes",
            })
        );
    }

    /// The reason overrides change only the two value-derived strings, never
    /// the error variants or the size-specific wrong-length wording.
    #[test]
    fn decode_signature_with_reasons_overrides_only_the_named_reasons() {
        let overrides = SignatureReasonOverrides {
            empty: Some("signature value is empty"),
            invalid_encoding: Some("signature is not valid hex"),
        };
        assert_eq!(
            decode_signature_with_reasons("X-Sig", "", SignatureEncoding::Hex, 32, overrides),
            Err(VerifyError::MalformedHeader {
                header: "X-Sig",
                reason: "signature value is empty",
            })
        );
        assert_eq!(
            decode_signature_with_reasons(
                "X-Sig",
                "not hex!",
                SignatureEncoding::Hex,
                32,
                overrides
            ),
            Err(VerifyError::BadEncoding {
                reason: "signature is not valid hex",
            })
        );
        let short = "00".repeat(20);
        assert_eq!(
            decode_signature_with_reasons("X-Sig", &short, SignatureEncoding::Hex, 32, overrides),
            Err(VerifyError::BadEncoding {
                reason: "signature does not decode to 32 bytes",
            })
        );

        // A default override set is exactly the canonical mapping.
        assert_eq!(
            decode_signature_with_reasons(
                "X-Sig",
                "",
                SignatureEncoding::Hex,
                32,
                SignatureReasonOverrides::default()
            ),
            Err(VerifyError::MalformedHeader {
                header: "X-Sig",
                reason: "header is empty",
            })
        );
    }

    /// The prefixed decoder strips a well-formed prefix and then defers to the
    /// canonical decoder for a hex or base64 digest of the expected length.
    #[test]
    fn decode_prefixed_signature_accepts_well_formed_values() {
        let hex = "00".repeat(32);
        assert_eq!(
            decode_prefixed_signature(
                "X-Sig",
                &format!("sha256={hex}"),
                PrefixedSignature {
                    prefix: "sha256=",
                    missing_prefix_reason: "missing `sha256=` prefix",
                    empty_after_prefix_reason: "empty signature after `sha256=` prefix",
                    encoding: SignatureEncoding::Hex,
                    expected_len: 32,
                },
            ),
            Ok(vec![0_u8; 32])
        );
    }

    /// The prefixed decoder adds exactly two diagnoses on top of the canonical
    /// mapping — an empty value, a missing prefix, and an empty digest — and
    /// preserves the size-specific wrong-length wording.
    #[test]
    fn decode_prefixed_signature_preserves_the_error_mapping() {
        let shape = PrefixedSignature {
            prefix: "v0=",
            missing_prefix_reason: "signature must start with the documented `v0=` scheme prefix",
            empty_after_prefix_reason: "empty signature after `v0=` prefix",
            encoding: SignatureEncoding::Hex,
            expected_len: 32,
        };
        assert_eq!(
            decode_prefixed_signature("X-Sig", "", shape),
            Err(VerifyError::MalformedHeader {
                header: "X-Sig",
                reason: "header is empty",
            })
        );
        assert_eq!(
            decode_prefixed_signature("X-Sig", "sha256=00", shape),
            Err(VerifyError::MalformedHeader {
                header: "X-Sig",
                reason: "signature must start with the documented `v0=` scheme prefix",
            })
        );
        assert_eq!(
            decode_prefixed_signature("X-Sig", "v0=", shape),
            Err(VerifyError::MalformedHeader {
                header: "X-Sig",
                reason: "empty signature after `v0=` prefix",
            })
        );
        assert_eq!(
            decode_prefixed_signature("X-Sig", "v0=not hex!", shape),
            Err(VerifyError::BadEncoding {
                reason: "signature is not valid hexadecimal",
            })
        );
        let short = format!("v0={}", "00".repeat(20));
        assert_eq!(
            decode_prefixed_signature("X-Sig", &short, shape),
            Err(VerifyError::BadEncoding {
                reason: "signature does not decode to 32 bytes",
            })
        );
    }

    /// Every length this crate's canonical parsers pin gets its own wording,
    /// and an unmodelled length falls back to a generic message rather than
    /// borrowing a real size's.
    #[test]
    fn signature_length_reason_names_each_pinned_size() {
        assert_eq!(
            signature_length_reason(20),
            "signature does not decode to 20 bytes"
        );
        assert_eq!(
            signature_length_reason(32),
            "signature does not decode to 32 bytes"
        );
        assert_eq!(
            signature_length_reason(64),
            "signature does not decode to 64 bytes"
        );
        assert_eq!(
            signature_length_reason(48),
            "signature does not decode to the expected number of bytes"
        );
    }

    /// Deterministically derives an Ed25519 keypair from `seed` and signs
    /// `message`; used to build local test vectors without pulling in a RNG.
    fn sign_with_seed(seed: [u8; 32], message: &[u8]) -> ([u8; 32], Vec<u8>) {
        use ed25519_dalek::Signer;

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        let sig = signing_key.sign(message);
        (*verifying_key.as_bytes(), sig.to_bytes().to_vec())
    }

    #[test]
    fn ed25519_verifies_genuine_signature() {
        let (public_key, signature) = sign_with_seed([7u8; 32], b"hello");
        assert!(verify_ed25519(&public_key, b"hello", &signature));
    }

    #[test]
    fn ed25519_rejects_tampered_malformed_and_wrong_key() {
        let (public_key, signature) = sign_with_seed([7u8; 32], b"hello");

        // Tampered message.
        assert!(!verify_ed25519(&public_key, b"hellO", &signature));

        // Tampered signature byte.
        let mut flipped = signature.clone();
        flipped[0] ^= 0x01;
        assert!(!verify_ed25519(&public_key, b"hello", &flipped));

        // Wrong length signature (63/65 bytes).
        assert!(!verify_ed25519(&public_key, b"hello", &signature[..63]));
        let mut padded = signature.clone();
        padded.push(0);
        assert!(!verify_ed25519(&public_key, b"hello", &padded));

        // Wrong-length public key.
        assert!(!verify_ed25519(&public_key[..31], b"hello", &signature));

        // Non-canonical / non-decodable public key (all-ones is not a valid
        // compressed point encoding).
        let bad_point = [0xffu8; 32];
        assert!(!verify_ed25519(&bad_point, b"hello", &signature));

        // Different key entirely.
        let (other_key, _) = sign_with_seed([8u8; 32], b"hello");
        assert!(!verify_ed25519(&other_key, b"hello", &signature));

        // Empty inputs fail closed instead of panicking.
        assert!(!verify_ed25519(b"", b"hello", &signature));
        assert!(!verify_ed25519(&public_key, b"", &[]));
    }

    /// The compressed all-zero point (`y = 0`, order 4) and the identity
    /// point (`0100…00`, order 1) are the two low-order keys reachable from a
    /// plausible operator mistake — a zero-filled config buffer and a
    /// zero-length/blank paste. Both decompress, so `from_bytes` accepts them,
    /// and either one makes the scheme forgeable (next test), so both must
    /// verify as `false`.
    #[test]
    fn ed25519_rejects_low_order_public_keys() {
        let (_, signature, message) = low_order_key_forgery();

        let mut identity = [0u8; ED25519_KEY_LEN];
        identity[0] = 1;

        for (label, key) in [("all-zero", [0u8; ED25519_KEY_LEN]), ("identity", identity)] {
            assert!(!verify_ed25519(&key, message, &signature), "{label} key");
            // A genuine signature must not verify under a low-order key
            // either: the strict path rejects the *key*, so no signature at
            // all can pass.
            let (real_key, real_signature) = sign_with_seed([7u8; 32], message);
            assert!(verify_ed25519(&real_key, message, &real_signature));
            assert!(
                !verify_ed25519(&key, message, &real_signature),
                "{label} key"
            );
        }
    }

    /// A fixed, publicly known 64-byte forgery under the all-zero key.
    ///
    /// `R` is the Ed25519 basepoint and `S = 1`, so `expected_R = [-k]A +
    /// [s]B = [-k]A + B` equals `R = B` exactly when `[k]A == O` — which for
    /// an order-4 `A` holds whenever the challenge `k` is divisible by 4, i.e.
    /// for a quarter of all messages. The message below is one such (found by
    /// trying inputs until the non-strict equation accepted it), which is what
    /// makes this a deterministic demonstration rather than a probabilistic
    /// one: nothing about the signature is secret, and no search happens at
    /// verification time.
    ///
    /// dalek's own `is_weak` docs describe the property this pins: *"A weak
    /// public key can be used to generate a signature that's valid for almost
    /// every message. `verify_strict` denies weak keys."*
    #[test]
    fn ed25519_rejects_the_low_order_key_forgery() {
        let (key, signature, message) = low_order_key_forgery();
        assert!(!verify_ed25519(&key, message, &signature));

        // The same fixed signature is also just a signature, and must not
        // start verifying for a well-formed key — the forgery is a property of
        // the key, not of a lucky message.
        let (real_key, _) = sign_with_seed([7u8; 32], message);
        assert!(!verify_ed25519(&real_key, message, &signature));
    }

    /// `(all-zero public key, fixed forgery signature, message the forgery
    /// verifies under dalek's non-strict equation)`.
    ///
    /// Frozen rather than computed so the test asserts one exact triple; see
    /// the doc block on the test that consumes it.
    fn low_order_key_forgery() -> ([u8; 32], [u8; 64], &'static [u8]) {
        let vector = decode(
            "5866666666666666666666666666666666666666666666666666666666666666\
             0100000000000000000000000000000000000000000000000000000000000000",
        );
        assert_eq!(vector.len(), ED25519_SIG_LEN);
        let mut signature = [0u8; ED25519_SIG_LEN];
        signature.copy_from_slice(&vector);
        ([0u8; ED25519_KEY_LEN], signature, b"attacker-chosen-0")
    }

    #[cfg(feature = "paypal")]
    mod paypal {
        #[cfg(not(feature = "std"))]
        use crate::test_helpers::*;

        use super::super::{check_rsa_pkcs1v15_sha256, crc32_body, extract_rsa_pubkey_from_x509};
        use crate::core::crypto::RsaSha256Check;
        use crate::core::error::VerifyError;
        use crate::core::secret::Secret;
        use crate::test_helpers::clocked_at;
        use crate::verify;
        use base64::Engine;
        use std::time::Duration;

        // Fixture provenance: the body, transmission ID/time, and webhook ID
        // are PayPal's own published example (developer.paypal.com "Verify
        // webhook signature" / "Integrate webhooks" REST docs). The X.509
        // certificate, the CRC-32 (Python `zlib.crc32`, independent of this
        // crate) and the RSA signature are locally generated for this test
        // over exactly the documented `transmission_id|transmission_time|
        // webhook_id|crc32` construction; the private key is not committed.
        const TRANSMISSION_ID: &str = "db49fb10-1343-11ef-ac58-e32457403f67";
        const TRANSMISSION_TIME: &str = "2024-05-16T05:19:23Z";
        const WEBHOOK_ID: &str = "0NH55953DH663215D";
        const CRC32_DECIMAL: u32 = 1_529_064_350;
        const SIGNATURE_B64: &str = "aGYe/s6lwrASh2zyTRIAz8Edo705ezMKekirejT08ev3VXdWAkq4JWADiNPUGelx5qrEKxC7mPIHmAwQ5hOT6unhY9n33M/DbXTKGsuITPdXRA7qYVmc2wsIp68BpzB6pC6+5vt/YLQvflsrwrutGa0KyZc5FinuYNN8pTNomv4uiygasWqfnDyKViKQPNZecowag6tY/9pj7+bgBu/joBpYUq0+cQxfGqNnlvywBJ7HCOf4edeTIvM/c1CvvAHGtNTU54kLjWGue640twn6iXPL8tnaABZ8Fr9m0z87v8oY0vBobERV0Yu8thUToKhvQEFF26Rckqy07VVddg1CmA==";
        const CERT_PEM: &[u8] = include_bytes!("../../tests/data/paypal_test_cert.pem");
        const OTHER_CERT_PEM: &[u8] = include_bytes!("../../tests/data/paypal_other_cert.pem");
        const BODY: &[u8] = include_bytes!("../../tests/data/paypal_docs_body.json");

        fn signature_bytes() -> Vec<u8> {
            match base64::engine::general_purpose::STANDARD.decode(SIGNATURE_B64) {
                Ok(bytes) => bytes,
                Err(_) => panic!("test-vector base64 must decode"),
            }
        }

        /// The exact signed string the frozen signature covers.
        fn signed_message() -> Vec<u8> {
            format!("{TRANSMISSION_ID}|{TRANSMISSION_TIME}|{WEBHOOK_ID}|{CRC32_DECIMAL}")
                .into_bytes()
        }

        fn rsa_key() -> rsa::RsaPublicKey {
            match extract_rsa_pubkey_from_x509(CERT_PEM) {
                Ok(key) => key,
                Err(_) => panic!("the committed test certificate must parse"),
            }
        }

        #[test]
        fn crc32_body_matches_independently_computed_vector() {
            // 1,529,064,350 was computed with Python's `zlib.crc32` (the same
            // IEEE CRC-32/ISO-HDLC the official PayPal sample code uses) over
            // the committed body bytes, independently of this crate.
            assert_eq!(crc32_body(BODY), CRC32_DECIMAL);
        }

        #[test]
        fn crc32_body_is_over_raw_bytes_and_is_deterministic() {
            // Same input, same output; and it is the raw bytes that are
            // checksummed, so re-serializing would change the result.
            assert_eq!(crc32_body(b"{}"), crc32_body(b"{}"));
            assert_ne!(crc32_body(b"{}"), crc32_body(b"{ }"));
            assert_ne!(crc32_body(BODY), crc32_body(b""));
        }

        #[test]
        fn extract_pubkey_accepts_pem_and_der() {
            let from_pem = match extract_rsa_pubkey_from_x509(CERT_PEM) {
                Ok(key) => key,
                Err(_) => panic!("PEM certificate must parse"),
            };

            let pem = match x509_parser::pem::parse_x509_pem(CERT_PEM) {
                Ok((_, pem)) => pem,
                Err(_) => panic!("PEM must parse"),
            };
            let from_der = match extract_rsa_pubkey_from_x509(&pem.contents) {
                Ok(key) => key,
                Err(_) => panic!("DER certificate must parse"),
            };
            assert_eq!(from_pem, from_der);
        }

        #[test]
        fn extract_pubkey_fails_closed_on_garbage() {
            assert_eq!(
                extract_rsa_pubkey_from_x509(b"definitely not a certificate"),
                Err(VerifyError::InvalidSecret {
                    reason: "certificate is not a valid X.509 certificate"
                })
            );
            assert_eq!(
                extract_rsa_pubkey_from_x509(b""),
                Err(VerifyError::InvalidSecret {
                    reason: "certificate is not a valid X.509 certificate"
                })
            );
            // A valid DER certificate with trailing garbage must fail closed
            // too (concatenated/mislabelled buffers are not accepted).
            let pem = match x509_parser::pem::parse_x509_pem(CERT_PEM) {
                Ok((_, pem)) => pem,
                Err(_) => panic!("PEM must parse"),
            };
            let mut der_with_garbage = pem.contents;
            der_with_garbage.push(0xde);
            assert!(matches!(
                extract_rsa_pubkey_from_x509(&der_with_garbage),
                Err(VerifyError::InvalidSecret { .. })
            ));
        }

        #[test]
        fn check_rsa_verifies_the_frozen_vector() {
            let key = rsa_key();
            let msg = signed_message();
            let sig = signature_bytes();
            assert_eq!(
                check_rsa_pkcs1v15_sha256(&key, &msg, &sig),
                RsaSha256Check::Verified
            );
        }

        #[test]
        fn check_rsa_classifies_wrong_length_signature() {
            let key = rsa_key();
            let msg = signed_message();
            let sig = signature_bytes();
            assert_eq!(
                check_rsa_pkcs1v15_sha256(&key, &msg, &sig[..sig.len() - 1]),
                RsaSha256Check::BadSignature
            );
            assert_eq!(
                check_rsa_pkcs1v15_sha256(&key, &msg, &[]),
                RsaSha256Check::BadSignature
            );
        }

        #[test]
        fn check_rsa_rejects_tampered_message_and_wrong_key() {
            let key = rsa_key();
            let other_key = match extract_rsa_pubkey_from_x509(OTHER_CERT_PEM) {
                Ok(key) => key,
                Err(_) => panic!("the committed other certificate must parse"),
            };
            let msg = signed_message();
            let sig = signature_bytes();

            // Flipped signature byte.
            let mut flipped = sig.clone();
            flipped[0] ^= 0x01;
            assert_eq!(
                check_rsa_pkcs1v15_sha256(&key, &msg, &flipped),
                RsaSha256Check::Mismatch
            );

            // Tampered message (a different signed string).
            let mut tampered = msg.clone();
            tampered[0] = if tampered[0] == b'd' { b'D' } else { b'd' };
            assert_eq!(
                check_rsa_pkcs1v15_sha256(&key, &tampered, &sig),
                RsaSha256Check::Mismatch
            );

            // Valid signature under a different key.
            assert_eq!(
                check_rsa_pkcs1v15_sha256(&other_key, &msg, &sig),
                RsaSha256Check::Mismatch
            );
        }

        #[test]
        fn full_pipeline_verifies_the_official_construction() {
            // The end-to-end proof: the frozen signature — produced over the
            // documented PayPal construction — verifies through `verify()`.
            let options = clocked_at(1_715_836_763, Some(Duration::from_secs(300)))
                .with_webhook_id(WEBHOOK_ID)
                .with_verifying_material(
                    crate::core::options::VerifyingKeyMaterial::X509Certificate(CERT_PEM.to_vec()),
                );
            let headers = [
                ("PayPal-Transmission-Id", TRANSMISSION_ID),
                ("PayPal-Transmission-Time", TRANSMISSION_TIME),
                ("PayPal-Transmission-Sig", SIGNATURE_B64),
                ("PayPal-Cert-Url", "https://example.invalid/cert"),
                ("PayPal-Auth-Algo", "SHA256withRSA"),
            ];
            assert_eq!(
                verify(
                    crate::Provider::PayPal,
                    &headers,
                    BODY,
                    &Secret::new("unused"),
                    options,
                ),
                Ok(())
            );
        }
    }
}
