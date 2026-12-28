//! Keys and the two kinds of signature made with them.
//!
//! Every key is a minisign keypair, written as its base64 public key (the `RW…`
//! line of a `.pub` file). It signs two ways:
//!
//! * **raw ed25519 over exact bytes**, for certificates, manifests and charters
//!   ([`verify_raw`]);
//! * **minisign**, for artifacts, so stock `minisign -V` verifies them too
//!   ([`verify_minisign`], or [`verify_minisign_reader`] for an artifact too
//!   large to hold in memory).

use std::fmt::Write as _;
use std::io;

use ed25519_dalek::Verifier;

/// Why a signature did not verify. A malformed key or signature is a broken
/// document; a signature that decodes and does not verify is tampering or the
/// wrong key. A caller tells them apart.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    #[error("malformed public key: {0}")]
    MalformedPublicKey(String),
    #[error("malformed signature: {0}")]
    MalformedSignature(String),
    #[error("the signature does not verify: {0}")]
    VerificationFailed(String),
}

/// Why what a reader gives was not verified: it could not be read to its end,
/// which says nothing about its signature, or its signature was refused.
#[derive(Debug, thiserror::Error)]
pub enum ReaderSignatureError {
    #[error("reading the signed bytes failed: {0}")]
    Read(#[source] io::Error),
    #[error(transparent)]
    Signature(#[from] SignatureError),
}

/// How much of a reader is held at a time while its signature is verified.
const READ_BUFFER_BYTES: usize = 64 * 1024;

/// Byte layout of a minisign public key: algorithm (2), key number (8), key (32).
const ALGORITHM_ED: &[u8; 2] = b"Ed";
const PUBLIC_KEY_BYTES: usize = 42;

/// A minisign public key, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// The base64 form it was read from, trimmed.
    pub text: String,
    /// The minisign key number as lowercase hex: which key signed something,
    /// in a form a person can search for.
    pub key_id: String,
    ed25519: [u8; 32],
}

impl PublicKey {
    /// Read a base64 minisign public key.
    pub fn parse(text: &str) -> Result<Self, SignatureError> {
        let text = text.trim();
        let bytes = crate::base64::decode(text)
            .ok_or_else(|| SignatureError::MalformedPublicKey("not valid base64".to_string()))?;
        if bytes.len() != PUBLIC_KEY_BYTES {
            return Err(SignatureError::MalformedPublicKey(format!(
                "expected {PUBLIC_KEY_BYTES} bytes, got {}",
                bytes.len()
            )));
        }
        if &bytes[0..2] != ALGORITHM_ED {
            return Err(SignatureError::MalformedPublicKey("not an ed25519 ('Ed') key".to_string()));
        }
        let mut ed25519 = [0u8; 32];
        ed25519.copy_from_slice(&bytes[10..42]);
        Ok(Self { text: text.to_string(), key_id: hex_lower(&bytes[2..10]), ed25519 })
    }

    /// Verify a base64 raw ed25519 signature over exactly `bytes`.
    pub fn verify(&self, signature: &str, bytes: &[u8]) -> Result<(), SignatureError> {
        let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&self.ed25519)
            .map_err(|e| SignatureError::MalformedPublicKey(e.to_string()))?;
        let raw = crate::base64::decode(signature.trim())
            .ok_or_else(|| SignatureError::MalformedSignature("not valid base64".to_string()))?;
        let raw: [u8; 64] = raw
            .try_into()
            .map_err(|v: Vec<u8>| SignatureError::MalformedSignature(format!("expected 64 bytes, got {}", v.len())))?;
        verifying_key
            .verify(bytes, &ed25519_dalek::Signature::from_bytes(&raw))
            .map_err(|e| SignatureError::VerificationFailed(e.to_string()))
    }
}

/// Verify a base64 raw ed25519 signature over exactly `bytes`, under the base64
/// minisign public key `public_key`.
pub fn verify_raw(public_key: &str, signature: &str, bytes: &[u8]) -> Result<(), SignatureError> {
    PublicKey::parse(public_key)?.verify(signature, bytes)
}

/// Verify a minisign signature document (a `.minisig` file's text) over
/// `bytes`. Its trusted comment is signed too, and is checked with it. Only a
/// prehashed signature is accepted, the kind minisign makes by default.
pub fn verify_minisign(public_key: &str, signature: &str, bytes: &[u8]) -> Result<(), SignatureError> {
    check_minisign(public_key, signature, |verifier| {
        verifier.update(bytes);
        Ok(())
    })
}

/// Verify a minisign signature document over everything `reader` gives until
/// it ends, as [`verify_minisign`] does over bytes: what one accepts or refuses
/// the other does too, with the same [`SignatureError`]. The bytes are read
/// through a buffer of fixed size and never held whole, whatever their length.
///
/// A key or signature that is refused whatever was signed is refused before
/// anything is read.
pub fn verify_minisign_reader(
    public_key: &str,
    signature: &str,
    mut reader: impl io::Read,
) -> Result<(), ReaderSignatureError> {
    check_minisign(public_key, signature, |verifier| {
        let mut buffer = vec![0u8; READ_BUFFER_BYTES];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(read) => verifier.update(&buffer[..read]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(ReaderSignatureError::Read(e)),
            }
        }
    })
}

/// The one check of a minisign signature: `feed` hands the verifier what was
/// signed.
fn check_minisign<E: From<SignatureError>>(
    public_key: &str,
    signature: &str,
    feed: impl FnOnce(&mut minisign_verify::StreamVerifier<'_>) -> Result<(), E>,
) -> Result<(), E> {
    let public_key = minisign_verify::PublicKey::from_base64(public_key.trim())
        .map_err(|e| SignatureError::MalformedPublicKey(e.to_string()))?;
    let signature = minisign_verify::Signature::decode(signature.trim())
        .map_err(|e| SignatureError::MalformedSignature(e.to_string()))?;
    let mut verifier = public_key.verify_stream(&signature).map_err(|e| {
        // A signature that is not prehashed is refused for its algorithm,
        // however the bytes were to be given.
        let e = match e {
            minisign_verify::Error::UnsupportedLegacyMode => minisign_verify::Error::UnexpectedAlgorithm,
            e => e,
        };
        SignatureError::VerificationFailed(e.to_string())
    })?;
    feed(&mut verifier)?;
    verifier.finalize().map_err(|e| SignatureError::VerificationFailed(e.to_string()).into())
}

/// The keys of a baked list: base64 public keys separated by commas, as a
/// build bakes them. Blank entries are not keys and are dropped; whether a
/// list has enough keys is the build's to refuse.
pub fn split_roots(baked: &str) -> Vec<&str> {
    baked.split(',').map(str::trim).filter(|key| !key.is_empty()).collect()
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").expect("writing to a String cannot fail");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Key;

    // TEST0003: a key reads back as the key that was written, its id the
    // minisign key number, and it verifies what its secret half signed and
    // nothing else.
    #[test]
    fn test0003_a_parsed_key_verifies_its_own_signature_only() {
        let key = Key::new(7);
        let other = Key::new(8);
        let parsed = PublicKey::parse(&key.public()).expect("a generated key parses");
        assert_eq!(parsed.key_id, key.id());
        assert_eq!(parsed.verify(&key.sign(b"bytes"), b"bytes"), Ok(()));
        assert!(matches!(parsed.verify(&key.sign(b"bytes"), b"bytez"), Err(SignatureError::VerificationFailed(_))));
        assert!(matches!(parsed.verify(&other.sign(b"bytes"), b"bytes"), Err(SignatureError::VerificationFailed(_))));
    }

    // TEST0004: a key of the wrong length or algorithm, and a signature of the
    // wrong length, are malformed rather than merely failing to verify.
    #[test]
    fn test0004_malformed_keys_and_signatures_are_named_as_such() {
        let key = Key::new(9);
        let mut wrong_algorithm = crate::base64::decode(&key.public()).unwrap();
        wrong_algorithm[0] = b'X';
        assert!(matches!(
            PublicKey::parse(&crate::base64::encode(&wrong_algorithm)),
            Err(SignatureError::MalformedPublicKey(_))
        ));
        assert!(matches!(PublicKey::parse("QUJD"), Err(SignatureError::MalformedPublicKey(_))));
        assert!(matches!(
            verify_raw(&key.public(), &crate::base64::encode(&[0u8; 63]), b"x"),
            Err(SignatureError::MalformedSignature(_))
        ));
    }

    // TEST0005: a baked list splits into its keys, whatever spacing and stray
    // separators it was written with.
    #[test]
    fn test0005_a_baked_list_splits_into_its_keys() {
        assert_eq!(split_roots(" RWa , RWb,,RWc ,"), vec!["RWa", "RWb", "RWc"]);
        assert!(split_roots(" , ").is_empty());
    }

    /// Gives `bytes` at most `most` at a time, interrupted before every read
    /// as a signal interrupts one, and records the largest buffer it was handed.
    struct Pieces<'a> {
        bytes: &'a [u8],
        most: usize,
        interrupted: bool,
        largest_buffer: usize,
    }

    impl<'a> Pieces<'a> {
        fn new(bytes: &'a [u8], most: usize) -> Self {
            Self { bytes, most, interrupted: false, largest_buffer: 0 }
        }
    }

    impl io::Read for Pieces<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.largest_buffer = self.largest_buffer.max(buffer.len());
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let most = self.most.min(buffer.len());
            io::Read::read(&mut self.bytes, &mut buffer[..most])
        }
    }

    /// A reader that must not be read.
    struct Unread;

    impl io::Read for Unread {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("read, though the key or signature is refused whatever was signed")
        }
    }

    /// An artifact longer than several read buffers, and no multiple of one.
    fn artifact() -> Vec<u8> {
        (0..3 * READ_BUFFER_BYTES + 77).map(|i| (i * 31 % 251) as u8).collect()
    }

    fn refusal(result: Result<(), ReaderSignatureError>) -> SignatureError {
        match result {
            Err(ReaderSignatureError::Signature(e)) => e,
            other => panic!("expected a refused signature, got {other:?}"),
        }
    }

    // TEST0027: one artifact and signature verify as bytes and through a
    // reader, whatever the sizes of the pieces it gives and however often a
    // read is interrupted, and the buffer read into does not grow with the
    // artifact.
    #[test]
    fn test0027_an_artifact_verifies_whole_and_read_in_pieces() {
        let key = Key::new(10);
        for bytes in [artifact(), Vec::new(), vec![7; 128], vec![7; 256], vec![7; READ_BUFFER_BYTES]] {
            let signature = key.minisign(&bytes, "file:artifact");
            assert_eq!(verify_minisign(&key.public(), &signature, &bytes), Ok(()));
            for most in [127, 4096, usize::MAX] {
                let mut pieces = Pieces::new(&bytes, most);
                verify_minisign_reader(&key.public(), &signature, &mut pieces)
                    .unwrap_or_else(|e| panic!("{} bytes, {most} at a time: {e}", bytes.len()));
                assert_eq!(pieces.largest_buffer, READ_BUFFER_BYTES);
            }
        }
    }

    // TEST0028: an artifact changed by one byte at its start, in its middle or
    // at its end, one cut short, one with a byte more, and a changed trusted
    // comment are refused as signatures that do not verify, the same way as
    // bytes and through a reader.
    #[test]
    fn test0028_a_changed_artifact_or_comment_is_refused_both_ways() {
        let key = Key::new(11);
        let bytes = artifact();
        let signature = key.minisign(&bytes, "file:artifact");
        let changed = |at: usize| {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            changed
        };
        let mut longer = bytes.clone();
        longer.push(0);
        let other_comment = signature.replace("file:artifact", "file:artefact");
        assert_ne!(other_comment, signature);

        for (what, signature, bytes) in [
            ("first byte", &signature, changed(0)),
            ("middle byte", &signature, changed(bytes.len() / 2)),
            ("last byte", &signature, changed(bytes.len() - 1)),
            ("cut short", &signature, bytes[..bytes.len() - 1].to_vec()),
            ("cut to nothing", &signature, Vec::new()),
            ("a byte more", &signature, longer),
            ("trusted comment", &other_comment, bytes.clone()),
        ] {
            let expected = SignatureError::VerificationFailed("The signature verification failed".to_string());
            assert_eq!(verify_minisign(&key.public(), signature, &bytes), Err(expected.clone()), "{what}");
            let read = verify_minisign_reader(&key.public(), signature, Pieces::new(&bytes, 4096));
            assert_eq!(refusal(read), expected, "{what}");
        }
    }

    // TEST0029: another key, a signature that is not prehashed though it is
    // good over the bytes, and a key or signature that does not decode are
    // each refused with the same error both ways, and nothing is read for them.
    #[test]
    fn test0029_what_is_refused_whatever_was_signed_is_refused_unread() {
        let key = Key::new(12);
        let bytes = b"artifact";
        let signature = key.minisign(bytes, "file:artifact");
        let not_prehashed = key.minisign_not_prehashed(bytes, "file:artifact");
        // The signature is good: minisign's own legacy mode takes it.
        minisign_verify::PublicKey::from_base64(&key.public())
            .unwrap()
            .verify(bytes, &minisign_verify::Signature::decode(&not_prehashed).unwrap(), true)
            .expect("a good signature of the kind that is not prehashed");

        let failed = |why: &str| SignatureError::VerificationFailed(why.to_string());
        let encoding = "Invalid encoding in minisign data".to_string();
        for (public_key, signature, expected) in [
            (
                Key::new(13).public(),
                signature.as_str(),
                failed("The signature was created with a different key than the one provided"),
            ),
            (key.public(), not_prehashed.as_str(), failed("Unexpected signature algorithm")),
            ("QUJD".to_string(), signature.as_str(), SignatureError::MalformedPublicKey(encoding.clone())),
            (key.public(), "no signature", SignatureError::MalformedSignature(encoding.clone())),
        ] {
            assert_eq!(verify_minisign(&public_key, signature, bytes), Err(expected.clone()));
            assert_eq!(refusal(verify_minisign_reader(&public_key, signature, Unread)), expected);
        }
    }

    // TEST0030: a read that fails, at once or after part of the artifact, is
    // told as the failed read it is, with its cause, and never as a signature
    // that does not verify.
    #[test]
    fn test0030_a_failed_read_is_no_failed_signature() {
        struct Fails;
        impl io::Read for Fails {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "the disk said no"))
            }
        }
        let key = Key::new(14);
        let bytes = artifact();
        let signature = key.minisign(&bytes, "file:artifact");
        for given in [0, READ_BUFFER_BYTES + 1, bytes.len()] {
            let reader = io::Read::chain(&bytes[..given], Fails);
            match verify_minisign_reader(&key.public(), &signature, reader) {
                Err(ReaderSignatureError::Read(e)) => {
                    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
                    assert_eq!(e.to_string(), "the disk said no");
                }
                other => panic!("expected a failed read after {given} bytes, got {other:?}"),
            }
        }
    }
}
