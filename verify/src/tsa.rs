//! RFC 3161 time stamp tokens, checked offline **at the token's own time** against roots that the caller names.
//!
//! A stamp must still verify years later, when the certificate of the time stamp authority (TSA) has expired. What matters
//! is that the certificate was valid when the TSA stamped, so its path is validated at the token's `genTime`. The roots
//! come from the caller, never from the platform's store. Revocation is **not** checked, and a report must say so.
//!
//! # What is accepted
//!
//! * The token is DER, byte-exact: it re-encodes to the same bytes, as does its SignedData and its TSTInfo.
//!   A BER, indefinite-length or unsorted-SET token is refused.
//! * `SignedData` version 3, eContentType `id-ct-TSTInfo`, the eContent present, exactly one `SignerInfo`
//!   (version 1, issuerAndSerialNumber), its digest algorithm listed in `digestAlgorithms`. Certificates
//!   are the `Certificate` choice only, and the signer's certificate **must** be in the token
//!   (`certReq = TRUE`); a leaf supplied out of band is never used.
//! * Signed attributes are required: `contentType` (= `id-ct-TSTInfo`), `messageDigest` (= the eContent
//!   digest) and `signingCertificateV2` (its first `ESSCertIDv2` hashes the signer certificate) each exactly
//!   once with one value; `signingTime` is tolerated and ignored. Anything else, ESS v1 included, is refused.
//!   An `ESSCertIDv2` may name its `hashAlgorithm` (SHA-256, the spelled-out default, or SHA-384/512, absent
//!   or NULL params): it is inside the signed attributes, so its spelling is not malleable.
//! * Digests SHA-256/384/512, every `digestAlgorithms` entry included. Signatures: ECDSA P-256/P-384 with SHA-256/384 (`ecdsa-with-SHA*`), RSA
//!   PKCS#1 v1.5 (`sha*WithRSAEncryption` or `rsaEncryption`) and RSA-PSS (canonical params, salt = hash
//!   length) on an `rsaEncryption` key, 2048-8192 bits. SHA-1 anything is refused.
//! * TSTInfo version 1, a SHA-256 `messageImprint` (absent or NULL params) equal to the caller's digest,
//!   no critical extension, and `tsa`, if present, naming the signer's subject.
//! * The signer certificate path-validates (webpki) to one of the roots at `genTime`, every EKU in the path
//!   allowing `timeStamping` if present; the leaf itself has a **critical** EKU that is exactly
//!   `{timeStamping}` (RFC 3161 §2.3) and a KeyUsage with `digitalSignature` or `nonRepudiation`.
//!
//! `genTime` is GeneralizedTime `YYYYMMDDHHMMSS[.f+]Z`; fractions are dropped (callers compare whole seconds).

use std::fmt;
use std::time::Duration;

use cms::cert::CertificateChoices;
use cms::cert::IssuerAndSerialNumber;
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{SignedData, SignerIdentifier};
use der::asn1::{Any, Int, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Sequence, Tag, Tagged};
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{ExtendedKeyUsage, KeyUsage};
use x509_cert::ext::Extensions;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;

// ---------------------------------------------------------------------------------------------------------
// Object identifiers
// ---------------------------------------------------------------------------------------------------------

const ID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const ID_CT_TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const ID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const ID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const ID_SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");
const ID_SIGNING_CERT_V1: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.12");
const ID_SIGNING_CERT_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const ID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const ID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const ID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
const ID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const ID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const ID_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const ID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const ID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const ID_RSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const ID_SHA256_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const ID_SHA384_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const ID_SHA512_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const ID_MGF1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");
const ID_EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const ID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const ID_KP_TIME_STAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
/// `id-kp-timeStamping`'s value bytes, for webpki's EKU validator.
const KP_TIME_STAMPING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];

/// The signature algorithms a path or a token signature may use (no SHA-1, no P-521, no ECDSA-SHA512).
static PATH_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::ring::ECDSA_P256_SHA256,
    webpki::ring::ECDSA_P256_SHA384,
    webpki::ring::ECDSA_P384_SHA256,
    webpki::ring::ECDSA_P384_SHA384,
    webpki::ring::RSA_PKCS1_2048_8192_SHA256,
    webpki::ring::RSA_PKCS1_2048_8192_SHA384,
    webpki::ring::RSA_PKCS1_2048_8192_SHA512,
    webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
];

// ---------------------------------------------------------------------------------------------------------
// The error
// ---------------------------------------------------------------------------------------------------------

/// Why a token was refused. Each of them means: this token proves no time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TsaError {
    /// Not DER, not byte-exact, or not the structure a timestamp token has.
    Malformed(&'static str),
    /// Well-formed, but outside the allow-list.
    Unsupported(&'static str),
    /// The `messageImprint` is not the digest of the stamped bytes.
    ImprintMismatch,
    /// The token does not carry the certificate its `SignerInfo` names.
    SignerMissing,
    /// A signed attribute is missing, repeated, unknown or wrong.
    Attributes(&'static str),
    /// The signature does not verify under the signer certificate.
    SignatureInvalid,
    /// The signer certificate does not path-validate to a root at `genTime`.
    Path(String),
    /// The signer certificate is not a TSA certificate (RFC 3161 §2.3).
    SignerCertificate(&'static str),
    /// A PEM input is not a list of certificates.
    Pem(String),
}

impl fmt::Display for TsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(w) => write!(f, "malformed timestamp token: {w}"),
            Self::Unsupported(w) => write!(f, "unsupported timestamp token: {w}"),
            Self::ImprintMismatch => {
                f.write_str("the token's messageImprint is not the stamped digest")
            }
            Self::SignerMissing => f.write_str("the token does not carry its signer's certificate"),
            Self::Attributes(w) => write!(f, "signed attributes: {w}"),
            Self::SignatureInvalid => f.write_str("the token signature does not verify"),
            Self::Path(w) => write!(f, "the TSA certificate does not validate at genTime: {w}"),
            Self::SignerCertificate(w) => write!(f, "the signer is not a TSA certificate: {w}"),
            Self::Pem(w) => write!(f, "PEM: {w}"),
        }
    }
}

impl std::error::Error for TsaError {}

fn malformed(what: &'static str) -> impl Fn(der::Error) -> TsaError {
    move |_| TsaError::Malformed(what)
}

// ---------------------------------------------------------------------------------------------------------
// RFC 3161 / RFC 5035 structures (CMS gives SignedData; these are the rest)
// ---------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Sequence)]
struct MessageImprint {
    hash_algorithm: AlgorithmIdentifierOwned,
    hashed_message: OctetString,
}

#[derive(Clone, Debug, Sequence)]
struct Accuracy {
    #[asn1(optional = "true")]
    seconds: Option<Int>,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    millis: Option<Int>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    micros: Option<Int>,
}

/// RFC 3161 §2.4.2 `TSTInfo`. `gen_time` is kept raw (the `der` type refuses fractional seconds).
#[derive(Clone, Debug, Sequence)]
struct TstInfo {
    version: Int,
    policy: ObjectIdentifier,
    message_imprint: MessageImprint,
    serial_number: Int,
    gen_time: Any,
    #[asn1(optional = "true")]
    accuracy: Option<Accuracy>,
    #[asn1(default = "Default::default")]
    ordering: bool,
    #[asn1(optional = "true")]
    nonce: Option<Int>,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    tsa: Option<GeneralName>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    extensions: Option<Extensions>,
}

#[derive(Clone, Debug, Sequence)]
struct IssuerSerial {
    issuer: Vec<GeneralName>,
    serial_number: SerialNumber,
}

#[derive(Clone, Debug, Sequence)]
struct EssCertIdV2 {
    /// `DEFAULT {algorithm id-sha256}`: absent means SHA-256. Spelled out is accepted too (see the check).
    #[asn1(optional = "true")]
    hash_algorithm: Option<AlgorithmIdentifierOwned>,
    cert_hash: OctetString,
    #[asn1(optional = "true")]
    issuer_serial: Option<IssuerSerial>,
}

#[derive(Clone, Debug, Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertIdV2>,
    #[asn1(optional = "true")]
    policies: Option<Vec<Any>>,
}

// ---------------------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------------------

/// Decode `bytes` as `T` and insist it re-encodes to exactly `bytes` (DER, not BER; sorted SETs).
fn exact<'a, T: Decode<'a> + Encode>(bytes: &'a [u8], what: &'static str) -> Result<T, TsaError> {
    let v = T::from_der(bytes).map_err(malformed(what))?;
    if v.to_der().map_err(malformed(what))? != bytes {
        return Err(TsaError::Malformed(what));
    }
    Ok(v)
}

/// A digest algorithm's parameters: absent or NULL.
fn null_or_absent(alg: &AlgorithmIdentifierOwned) -> bool {
    alg.parameters
        .as_ref()
        .is_none_or(|p| p.tag() == Tag::Null && p.value().is_empty())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn of(alg: &AlgorithmIdentifierOwned) -> Result<Self, TsaError> {
        if !null_or_absent(alg) {
            return Err(TsaError::Unsupported("digest algorithm parameters"));
        }
        match alg.oid {
            ID_SHA256 => Ok(Self::Sha256),
            ID_SHA384 => Ok(Self::Sha384),
            ID_SHA512 => Ok(Self::Sha512),
            _ => Err(TsaError::Unsupported(
                "digest algorithm (SHA-256/384/512 only)",
            )),
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha256 => ID_SHA256,
            Self::Sha384 => ID_SHA384,
            Self::Sha512 => ID_SHA512,
        }
    }

    fn len(self) -> u8 {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// The canonical DER of `RSASSA-PSS-params` for `hash`: that hash (NULL params), MGF1 over it, salt = the
/// hash length, trailer field 1 (default, omitted).
fn pss_params(hash: Hash) -> Result<Vec<u8>, TsaError> {
    let h = AlgorithmIdentifierOwned {
        oid: hash.oid(),
        parameters: Some(Any::new(Tag::Null, []).map_err(malformed("PSS"))?),
    }
    .to_der()
    .map_err(malformed("PSS"))?;
    let mgf = AlgorithmIdentifierOwned {
        oid: ID_MGF1,
        parameters: Some(Any::from_der(&h).map_err(malformed("PSS"))?),
    }
    .to_der()
    .map_err(malformed("PSS"))?;
    let tagged = |n: u8, body: &[u8]| -> Vec<u8> {
        let mut v = vec![0xa0 | n, u8::try_from(body.len()).expect("short")];
        v.extend_from_slice(body);
        v
    };
    let mut body = tagged(0, &h);
    body.extend(tagged(1, &mgf));
    body.extend(tagged(2, &[0x02, 0x01, hash.len()]));
    let mut out = vec![0x30, u8::try_from(body.len()).expect("short")];
    out.extend(body);
    Ok(out)
}

/// The webpki verifier for a SignerInfo's `signatureAlgorithm` and digest, over the signer's key.
fn signature_alg(
    sig_alg: &AlgorithmIdentifierOwned,
    digest: Hash,
    leaf: &Certificate,
) -> Result<&'static dyn SignatureVerificationAlgorithm, TsaError> {
    use webpki::ring as r;
    let spki = &leaf.tbs_certificate.subject_public_key_info.algorithm;
    let ec_curve = || -> Result<ObjectIdentifier, TsaError> {
        if spki.oid != ID_EC_PUBLIC_KEY {
            return Err(TsaError::Unsupported(
                "an ECDSA signature over a non-EC key",
            ));
        }
        spki.parameters
            .as_ref()
            .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
            .ok_or(TsaError::Unsupported("an EC key without a named curve"))
    };
    let need = |want: Hash| {
        if digest == want {
            Ok(())
        } else {
            Err(TsaError::Unsupported(
                "the signature algorithm disagrees with the digest algorithm",
            ))
        }
    };
    let rsa_key = || {
        if spki.oid == ID_RSA_ENCRYPTION {
            Ok(())
        } else {
            Err(TsaError::Unsupported(
                "an RSA signature over a non-rsaEncryption key",
            ))
        }
    };
    let pkcs1 = |h: Hash| match h {
        Hash::Sha256 => r::RSA_PKCS1_2048_8192_SHA256,
        Hash::Sha384 => r::RSA_PKCS1_2048_8192_SHA384,
        Hash::Sha512 => r::RSA_PKCS1_2048_8192_SHA512,
    };
    match sig_alg.oid {
        ID_ECDSA_SHA256 | ID_ECDSA_SHA384 => {
            if sig_alg.parameters.is_some() {
                return Err(TsaError::Unsupported(
                    "ECDSA signature algorithm parameters",
                ));
            }
            let h = if sig_alg.oid == ID_ECDSA_SHA256 {
                Hash::Sha256
            } else {
                Hash::Sha384
            };
            need(h)?;
            match (ec_curve()?, h) {
                (ID_P256, Hash::Sha256) => Ok(r::ECDSA_P256_SHA256),
                (ID_P256, _) => Ok(r::ECDSA_P256_SHA384),
                (ID_P384, Hash::Sha256) => Ok(r::ECDSA_P384_SHA256),
                (ID_P384, _) => Ok(r::ECDSA_P384_SHA384),
                _ => Err(TsaError::Unsupported("EC curve (P-256/P-384 only)")),
            }
        }
        ID_SHA256_RSA | ID_SHA384_RSA | ID_SHA512_RSA | ID_RSA_ENCRYPTION => {
            if !null_or_absent(sig_alg) {
                return Err(TsaError::Unsupported("RSA signature algorithm parameters"));
            }
            rsa_key()?;
            match sig_alg.oid {
                ID_SHA256_RSA => need(Hash::Sha256)?,
                ID_SHA384_RSA => need(Hash::Sha384)?,
                ID_SHA512_RSA => need(Hash::Sha512)?,
                _ => {}
            }
            Ok(pkcs1(digest))
        }
        ID_RSA_PSS => {
            rsa_key()?;
            let params = sig_alg
                .parameters
                .as_ref()
                .ok_or(TsaError::Unsupported("RSA-PSS without parameters"))?
                .to_der()
                .map_err(malformed("PSS"))?;
            if params != pss_params(digest)? {
                return Err(TsaError::Unsupported(
                    "RSA-PSS parameters (the digest's hash, MGF1 over it, salt = hash length)",
                ));
            }
            Ok(match digest {
                Hash::Sha256 => r::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
                Hash::Sha384 => r::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
                Hash::Sha512 => r::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
            })
        }
        _ => Err(TsaError::Unsupported("signature algorithm")),
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// GeneralizedTime `YYYYMMDDHHMMSS[.f+]Z` (DER: UTC, no trailing fraction zero), to whole Unix seconds.
fn gen_time_secs(t: &Any) -> Result<u64, TsaError> {
    const BAD: TsaError = TsaError::Malformed("genTime");
    if t.tag() != Tag::GeneralizedTime {
        return Err(BAD);
    }
    let s = t.value();
    let (Some(b'Z'), true) = (s.last(), s.len() >= 15) else {
        return Err(BAD);
    };
    let (main, frac) = s[..s.len() - 1].split_at(14);
    if !main.iter().all(u8::is_ascii_digit) {
        return Err(BAD);
    }
    if !frac.is_empty() {
        let digits = &frac[1..];
        if frac[0] != b'.'
            || digits.is_empty()
            || !digits.iter().all(u8::is_ascii_digit)
            || digits.last() == Some(&b'0')
        {
            return Err(BAD);
        }
    }
    let n = |r: std::ops::Range<usize>| {
        main[r]
            .iter()
            .fold(0i64, |a, d| a * 10 + i64::from(d - b'0'))
    };
    let (y, mo, d, h, mi, se) = (n(0..4), n(4..6), n(6..8), n(8..10), n(10..12), n(12..14));
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mdays = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let month_ok = (1..=12).contains(&mo);
    if y < 1970
        || !month_ok
        || d < 1
        || d > mdays[usize::try_from(mo - 1).map_err(|_| BAD)?]
        || h > 23
        || mi > 59
        || se > 59
    {
        return Err(BAD);
    }
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3_600 + mi * 60 + se;
    u64::try_from(secs).map_err(|_| BAD)
}

fn single_value(attr: &x509_cert::attr::Attribute) -> Result<&Any, TsaError> {
    match attr.values.as_slice() {
        [v] => Ok(v),
        _ => Err(TsaError::Attributes(
            "an attribute with other than one value",
        )),
    }
}

/// RFC 3161 §2.3 and RFC 5280 on the signer certificate itself (webpki checks the path, not these).
fn check_tsa_leaf(leaf: &Certificate) -> Result<(), TsaError> {
    let exts = leaf
        .tbs_certificate
        .extensions
        .as_deref()
        .unwrap_or_default();
    let find = |oid| {
        let mut it = exts.iter().filter(move |e| e.extn_id == oid);
        match (it.next(), it.next()) {
            (Some(e), None) => Ok(Some(e)),
            (None, _) => Ok(None),
            _ => Err(TsaError::SignerCertificate("a repeated extension")),
        }
    };
    let eku = find(ID_EXT_KEY_USAGE)?.ok_or(TsaError::SignerCertificate("no extendedKeyUsage"))?;
    if !eku.critical {
        return Err(TsaError::SignerCertificate(
            "extendedKeyUsage is not critical",
        ));
    }
    let purposes = ExtendedKeyUsage::from_der(eku.extn_value.as_bytes())
        .map_err(|_| TsaError::SignerCertificate("extendedKeyUsage does not parse"))?;
    if purposes.0 != [ID_KP_TIME_STAMPING] {
        return Err(TsaError::SignerCertificate(
            "extendedKeyUsage is not exactly timeStamping",
        ));
    }
    let ku = find(ID_KEY_USAGE)?.ok_or(TsaError::SignerCertificate("no keyUsage"))?;
    let ku = KeyUsage::from_der(ku.extn_value.as_bytes())
        .map_err(|_| TsaError::SignerCertificate("keyUsage does not parse"))?;
    if !(ku.digital_signature() || ku.non_repudiation()) {
        return Err(TsaError::SignerCertificate(
            "keyUsage allows neither digitalSignature nor nonRepudiation",
        ));
    }
    Ok(())
}

fn sid_matches(sid: &IssuerAndSerialNumber, cert: &Certificate) -> bool {
    sid.issuer == cert.tbs_certificate.issuer
        && sid.serial_number == cert.tbs_certificate.serial_number
}

// ---------------------------------------------------------------------------------------------------------
// The check
// ---------------------------------------------------------------------------------------------------------

/// Verify `token` (a DER `TimeStampToken`, CMS `ContentInfo`) stamps `expected_sha256`, signed by a TSA
/// whose certificate validates to one of `roots` (DER certificates) **at the token's genTime**. Returns that time, in whole
/// seconds since the Unix epoch.
///
/// # Errors
///
/// [`TsaError`], naming the first rule the token breaks (see the module doc for what is accepted).
pub fn verify_token(
    token: &[u8],
    expected_sha256: &[u8; 32],
    roots: &[Vec<u8>],
) -> Result<u64, TsaError> {
    // 1. Structure, DER-exact at every layer we parse into.
    let ci: ContentInfo = exact(token, "ContentInfo")?;
    if ci.content_type != ID_SIGNED_DATA {
        return Err(TsaError::Malformed("not SignedData"));
    }
    let sd_der = ci.content.to_der().map_err(malformed("SignedData"))?;
    let sd: SignedData = exact(&sd_der, "SignedData")?;
    if sd.version != CmsVersion::V3 {
        return Err(TsaError::Unsupported("SignedData version (3 only)"));
    }
    let encap = &sd.encap_content_info;
    if encap.econtent_type != ID_CT_TST_INFO {
        return Err(TsaError::Malformed("eContentType is not id-ct-TSTInfo"));
    }
    let econtent = encap
        .econtent
        .as_ref()
        .ok_or(TsaError::Malformed("no eContent"))?;
    if econtent.tag() != Tag::OctetString {
        return Err(TsaError::Malformed(
            "eContent is not a primitive OCTET STRING",
        ));
    }
    let tst_der = econtent.value();
    let tst: TstInfo = exact(tst_der, "TSTInfo")?;

    // 2. TSTInfo.
    if tst.version.as_bytes() != [1] {
        return Err(TsaError::Unsupported("TSTInfo version (1 only)"));
    }
    let imprint = &tst.message_imprint;
    if imprint.hash_algorithm.oid != ID_SHA256 || !null_or_absent(&imprint.hash_algorithm) {
        return Err(TsaError::Unsupported(
            "messageImprint algorithm (SHA-256 only)",
        ));
    }
    if imprint.hashed_message.as_bytes() != expected_sha256 {
        return Err(TsaError::ImprintMismatch);
    }
    if tst.extensions.iter().flatten().any(|e| e.critical) {
        return Err(TsaError::Unsupported("a critical TSTInfo extension"));
    }
    let gen_time = gen_time_secs(&tst.gen_time)?;

    // 3. The one signer and its certificate, from the token only.
    let [si] = sd.signer_infos.0.as_slice() else {
        return Err(TsaError::Unsupported("other than exactly one SignerInfo"));
    };
    if si.version != CmsVersion::V1 {
        return Err(TsaError::Unsupported(
            "SignerInfo version (1, issuerAndSerialNumber, only)",
        ));
    }
    let SignerIdentifier::IssuerAndSerialNumber(sid) = &si.sid else {
        return Err(TsaError::Unsupported("a subjectKeyIdentifier signer id"));
    };
    let digest = Hash::of(&si.digest_alg)?;
    // Every listed digest is on the allow-list (no SHA-1 anywhere), and the signer's is among them.
    for a in sd.digest_algorithms.iter() {
        Hash::of(a)?;
    }
    if !sd
        .digest_algorithms
        .iter()
        .any(|a| a.oid == si.digest_alg.oid)
    {
        return Err(TsaError::Malformed(
            "the signer's digest is not in digestAlgorithms",
        ));
    }
    let mut certs = Vec::new();
    for c in sd.certificates.iter().flat_map(|s| s.0.iter()) {
        match c {
            CertificateChoices::Certificate(c) => certs.push(c),
            CertificateChoices::Other(_) => {
                return Err(TsaError::Unsupported("a non-X.509 certificate choice"));
            }
        }
    }
    let mut signers = certs.iter().filter(|c| sid_matches(sid, c));
    let leaf = match (signers.next(), signers.next()) {
        (Some(l), None) => *l,
        (None, _) => return Err(TsaError::SignerMissing),
        _ => return Err(TsaError::Malformed("two certificates match the signer id")),
    };
    let leaf_der = leaf.to_der().map_err(malformed("certificate"))?;

    // 4. Signed attributes.
    let attrs = si
        .signed_attrs
        .as_ref()
        .ok_or(TsaError::Attributes("none"))?;
    let (mut content_type, mut message_digest, mut signing_cert) = (None, None, None);
    for a in attrs.iter() {
        let slot = match a.oid {
            ID_CONTENT_TYPE => &mut content_type,
            ID_MESSAGE_DIGEST => &mut message_digest,
            ID_SIGNING_CERT_V2 => &mut signing_cert,
            ID_SIGNING_TIME => {
                single_value(a)?;
                continue;
            }
            ID_SIGNING_CERT_V1 => {
                return Err(TsaError::Attributes(
                    "ESS signingCertificate v1 (SHA-1) is refused",
                ));
            }
            _ => return Err(TsaError::Attributes("an attribute outside the allow-list")),
        };
        if slot.replace(single_value(a)?).is_some() {
            return Err(TsaError::Attributes("a repeated attribute"));
        }
    }
    let content_type = content_type.ok_or(TsaError::Attributes("no contentType"))?;
    if content_type.decode_as::<ObjectIdentifier>().ok() != Some(ID_CT_TST_INFO) {
        return Err(TsaError::Attributes("contentType is not id-ct-TSTInfo"));
    }
    let md = message_digest.ok_or(TsaError::Attributes("no messageDigest"))?;
    if md.tag() != Tag::OctetString || md.value() != digest.digest(tst_der) {
        return Err(TsaError::Attributes(
            "messageDigest is not the TSTInfo digest",
        ));
    }
    let sc_any = signing_cert.ok_or(TsaError::Attributes("no signingCertificateV2"))?;
    let sc_der = sc_any.to_der().map_err(malformed("signingCertificateV2"))?;
    let sc: SigningCertificateV2 = exact(&sc_der, "signingCertificateV2")?;
    let first = sc.certs.first().ok_or(TsaError::Attributes(
        "signingCertificateV2 lists no certificate",
    ))?;
    // An ESSCertIDv2 that spells out its DEFAULT (SHA-256) is accepted: real TSAs emit it, and the attribute
    // sits inside the signed bytes, so the spelling cannot be altered without breaking the signature.
    let cert_hash = first
        .hash_algorithm
        .as_ref()
        .map_or(Ok(Hash::Sha256), Hash::of)?;
    if first.cert_hash.as_bytes() != cert_hash.digest(&leaf_der) {
        return Err(TsaError::Attributes(
            "signingCertificateV2 does not hash the signer certificate",
        ));
    }
    if let Some(is) = &first.issuer_serial {
        let issuer_ok = matches!(is.issuer.as_slice(),
            [GeneralName::DirectoryName(n)] if *n == leaf.tbs_certificate.issuer);
        if !issuer_ok || is.serial_number != leaf.tbs_certificate.serial_number {
            return Err(TsaError::Attributes(
                "signingCertificateV2 names another certificate",
            ));
        }
    }

    // 5. The signature, over the DER of the signed attributes as a SET.
    let alg = signature_alg(&si.signature_algorithm, digest, leaf)?;
    let msg = attrs.to_der().map_err(malformed("signedAttrs"))?;
    let leaf_cd = CertificateDer::from(leaf_der.as_slice());
    let ee = webpki::EndEntityCert::try_from(&leaf_cd)
        .map_err(|e| TsaError::Path(format!("the signer certificate: {e}")))?;
    ee.verify_signature(alg, &msg, si.signature.as_bytes())
        .map_err(|_| TsaError::SignatureInvalid)?;

    // 6. The path, at genTime, to a caller root.
    let root_ders: Vec<CertificateDer<'_>> = roots
        .iter()
        .map(|r| CertificateDer::from(r.as_slice()))
        .collect();
    let anchors = root_ders
        .iter()
        .map(webpki::anchor_from_trusted_cert)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TsaError::Path(format!("a root does not parse: {e}")))?;
    let mut inter_ders = Vec::new();
    for c in certs.iter().filter(|c| !sid_matches(sid, c)) {
        inter_ders.push(c.to_der().map_err(malformed("certificate"))?);
    }
    let inters: Vec<CertificateDer<'_>> = inter_ders
        .iter()
        .map(|d| CertificateDer::from(d.as_slice()))
        .collect();
    ee.verify_for_usage(
        PATH_ALGS,
        &anchors,
        &inters,
        UnixTime::since_unix_epoch(Duration::from_secs(gen_time)),
        webpki::KeyUsage::required_if_present(KP_TIME_STAMPING),
        None,
        None,
    )
    .map_err(|e| TsaError::Path(e.to_string()))?;
    check_tsa_leaf(leaf)?;
    if let Some(name) = &tst.tsa {
        if !matches!(name, GeneralName::DirectoryName(n) if *n == leaf.tbs_certificate.subject) {
            return Err(TsaError::Malformed("TSTInfo.tsa does not name the signer"));
        }
    }

    Ok(gen_time)
}

/// Every `CERTIFICATE` block in `pem`, as DER, in order. Any other block, or a block that is not a
/// certificate, is an error.
///
/// # Errors
///
/// [`TsaError::Pem`].
pub fn pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, TsaError> {
    let certs =
        Certificate::load_pem_chain(pem.as_bytes()).map_err(|e| TsaError::Pem(e.to_string()))?;
    certs
        .iter()
        .map(|c| c.to_der().map_err(|e| TsaError::Pem(e.to_string())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-03-15T12:00:00Z, the time of most tokens.
    const MARCH_15: u64 = 1_773_576_000;

    fn file(name: &str) -> Vec<u8> {
        let p = format!("{}/fixtures/tsa/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
    }

    fn roots(names: &[&str]) -> Vec<Vec<u8>> {
        let pem = |n: &&str| String::from_utf8(file(n)).unwrap();
        let certs = |n| pem_certificates(&pem(n)).unwrap();
        names.iter().flat_map(certs).collect()
    }

    /// `token` over the digest of `data.bin`, which every token here stamps.
    fn verify(token: &[u8]) -> Result<u64, TsaError> {
        let digest = Sha256::digest(file("data.bin")).into();
        verify_token(token, &digest, &roots(&["root-ec.pem", "root-rsa.pem"]))
    }

    #[test]
    fn each_token_has_its_answer() {
        for (name, time) in [
            ("ec-p256", MARCH_15),
            ("rsa-pkcs1", MARCH_15),
            ("rsa-sha512", MARCH_15),
            ("rsa-pss", MARCH_15),
            ("via-intermediate", MARCH_15),
            ("fractional", MARCH_15),
            // 2026-01-15, by a certificate that ended on 2026-02-01: judged at the token's time, not now.
            ("expired-now", 1_768_478_400),
        ] {
            assert_eq!(verify(&file(&format!("{name}.tst"))), Ok(time), "{name}");
        }
        for (name, why) in [
            ("after-expiry", "does not validate at genTime"),
            ("before-valid", "does not validate at genTime"),
            ("eku-not-critical", "extendedKeyUsage is not critical"),
            ("eku-two", "extendedKeyUsage is not exactly timeStamping"),
            ("no-digital-signature", "keyUsage allows neither"),
            ("no-certs", "does not carry its signer's certificate"),
            ("sha1", "unsupported"),
        ] {
            let said = verify(&file(&format!("{name}.tst"))).unwrap_err();
            assert!(said.to_string().contains(why), "{name}: not {why:?}");
        }
        // No fixture is left out.
        let dir = format!("{}/fixtures/tsa", env!("CARGO_MANIFEST_DIR"));
        let tokens = std::fs::read_dir(dir).unwrap().filter(|e| {
            let path = e.as_ref().unwrap().path();
            path.extension().is_some_and(|x| x == "tst")
        });
        assert_eq!(tokens.count(), 14);
    }

    #[test]
    fn another_root_or_digest_is_refused() {
        let token = file("ec-p256.tst");
        let digest = Sha256::digest(file("data.bin")).into();
        for others in [&["other-root.pem", "root-rsa.pem"][..], &[]] {
            let said = verify_token(&token, &digest, &roots(others));
            assert!(matches!(said, Err(TsaError::Path(_))), "{said:?}");
        }
        let said = verify_token(&token, &[0; 32], &roots(&["root-ec.pem"]));
        assert_eq!(said, Err(TsaError::ImprintMismatch));
    }

    #[test]
    fn a_changed_or_respelled_token_is_refused() {
        for name in ["ec-p256.tst", "rsa-pss.tst"] {
            // The signature is the last thing in a token.
            let mut t = file(name);
            *t.last_mut().unwrap() ^= 1;
            assert_eq!(verify(&t), Err(TsaError::SignatureInvalid), "{name}");
        }
        let good = file("ec-p256.tst");
        let trailing = [&good[..], &[0]].concat();
        // The outer length with a leading zero: BER, not DER.
        let long_length = [&[0x30, 0x83, 0x00], &good[2..]].concat();
        for t in [trailing, long_length] {
            assert!(matches!(verify(&t), Err(TsaError::Malformed(_))));
        }
        // The parameters of RSA-PSS are not signed: only the one usual form is read.
        let mut t = file("rsa-pss.tst");
        let want = pss_params(Hash::Sha256).unwrap();
        let at = t.windows(want.len()).position(|w| w == want).unwrap();
        t[at + want.len() - 1] += 1;
        assert!(matches!(verify(&t), Err(TsaError::Unsupported(_))));
    }

    #[test]
    fn a_time_is_utc_in_whole_or_part_seconds() {
        let time = |s: &str| gen_time_secs(&Any::new(Tag::GeneralizedTime, s.as_bytes()).unwrap());
        assert_eq!(time("20260315120000.999Z"), Ok(MARCH_15));
        assert_eq!(time("20240229235959Z"), Ok(1_709_251_199));
        for bad in [
            "20260315120000",
            "20260315120000+0000",
            "20260315120000.50Z",
            "20250229000000Z",
            "20260315120060Z",
            "19691231235959Z",
        ] {
            assert!(time(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_root_file_holds_only_certificates() {
        let two = [file("root-ec.pem"), file("root-rsa.pem")].concat();
        let two = String::from_utf8(two).unwrap();
        assert_eq!(pem_certificates(&two).unwrap().len(), 2);
        let other = two.replace("CERTIFICATE", "PRIVATE KEY");
        assert!(pem_certificates(&other).is_err());
    }
}
