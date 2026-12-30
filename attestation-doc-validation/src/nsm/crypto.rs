pub(crate) use aws_nitro_enclaves_cose::crypto::Hash;
use aws_nitro_enclaves_cose::crypto::MessageDigest;
use aws_nitro_enclaves_cose::error::CoseError;

use sha2::{Digest, Sha256, Sha384, Sha512};

/// Type that implements the hashing used to verify COSE signatures
pub(crate) struct CryptoClient;

macro_rules! compute_hash {
    ($hash:ident, $data:ident) => {
        let mut hasher = $hash::new();
        hasher.update($data);
        let msg_digest = hasher.finalize();
        return Ok(msg_digest.to_vec());
    };
}

impl Hash for CryptoClient {
    fn hash(digest: MessageDigest, data: &[u8]) -> Result<Vec<u8>, CoseError> {
        match digest {
            MessageDigest::Sha256 => {
                compute_hash!(Sha256, data);
            }
            MessageDigest::Sha384 => {
                compute_hash!(Sha384, data);
            }
            MessageDigest::Sha512 => {
                compute_hash!(Sha512, data);
            }
        }
    }
}
