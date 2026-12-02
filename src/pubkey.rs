// SPDX-License-Identifier: CC0-1.0

//! Public key types
//!
//! With the `secp256k1` feature enabled (the default), this module simply re-exports the
//! [`bitcoin`] key types.
//!
//! Without it, the [`bitcoin`] key types are not available, and this module provides
//! `SerializedPublicKey` and `SerializedXOnlyPublicKey` instead. These keys are stored in
//! their serialized form and **are not validated to be points on the secp256k1 curve** (only
//! their length and prefix byte are checked). It is the caller's responsibility to only construct
//! them from valid public keys (e.g. derived using an external secp256k1 implementation).
//!
//! Only compressed (33-byte) ECDSA public keys are supported without `secp256k1`.
//!
//! The rest of the crate refers to `crate::pubkey::{PublicKey, XOnlyPublicKey, ...}`, so that it
//! compiles unmodified in both configurations.

#[cfg(feature = "secp256k1")]
pub(crate) use bitcoin::key::{FromSliceError, PublicKey, XOnlyPublicKey};
#[cfg(feature = "secp256k1")]
pub(crate) use bitcoin::secp256k1::Error as XOnlyFromSliceError;

#[cfg(not(feature = "secp256k1"))]
pub use self::serialized::{
    FromSliceError, SerializedPublicKey, SerializedXOnlyPublicKey, XOnlyFromSliceError,
};
#[cfg(not(feature = "secp256k1"))]
pub(crate) use self::serialized::{
    SerializedPublicKey as PublicKey, SerializedXOnlyPublicKey as XOnlyPublicKey,
};

// The helpers below wrap the few `bitcoin` APIs used by this crate which require `secp256k1`.

/// Converts a public key to an x-only public key (dropping the parity).
#[cfg(feature = "secp256k1")]
pub(crate) fn to_x_only(pk: PublicKey) -> XOnlyPublicKey { XOnlyPublicKey::from(pk.inner) }

/// Converts a public key to an x-only public key (dropping the parity).
#[cfg(not(feature = "secp256k1"))]
pub(crate) fn to_x_only(pk: PublicKey) -> XOnlyPublicKey { pk.x_only() }

/// Serializes a public key in the format used for sorting `sortedmulti()` keys.
#[cfg(feature = "secp256k1")]
pub(crate) fn sort_key(pk: &PublicKey) -> [u8; 33] { pk.inner.serialize() }

/// Serializes a public key in the format used for sorting `sortedmulti()` keys.
#[cfg(not(feature = "secp256k1"))]
pub(crate) fn sort_key(pk: &PublicKey) -> [u8; 33] { pk.to_bytes() }

/// Pushes a public key onto the script (same as `Builder::push_key`).
#[cfg(feature = "secp256k1")]
pub(crate) fn push_key(
    builder: bitcoin::script::Builder,
    pk: &PublicKey,
) -> bitcoin::script::Builder {
    builder.push_key(pk)
}

/// Pushes a public key onto the script (same as `Builder::push_key`).
#[cfg(not(feature = "secp256k1"))]
pub(crate) fn push_key(
    builder: bitcoin::script::Builder,
    pk: &PublicKey,
) -> bitcoin::script::Builder {
    builder.push_slice(pk.to_bytes())
}

#[cfg(not(feature = "secp256k1"))]
mod serialized {
    use core::fmt;

    use bitcoin::hashes::Hash;
    use bitcoin::key::PubkeyHash;

    /// Error parsing a serialized public key.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum FromSliceError {
        /// Invalid length (only compressed keys are supported).
        InvalidLength(usize),
        /// Invalid prefix byte (must be `0x02` or `0x03`).
        InvalidPrefix(u8),
    }

    impl fmt::Display for FromSliceError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match *self {
                Self::InvalidLength(n) => write!(f, "invalid public key length {}", n),
                Self::InvalidPrefix(b) => write!(f, "invalid public key prefix {:#04x}", b),
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for FromSliceError {}

    /// Error parsing a serialized x-only public key.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum XOnlyFromSliceError {
        /// Invalid length (must be 32 bytes).
        InvalidLength(usize),
    }

    impl fmt::Display for XOnlyFromSliceError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match *self {
                Self::InvalidLength(n) => write!(f, "invalid x-only public key length {}", n),
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for XOnlyFromSliceError {}

    /// A compressed ECDSA public key, in its 33-byte serialized form.
    ///
    /// **The key is not validated to be a point on the secp256k1 curve.**
    #[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct SerializedPublicKey([u8; 33]);

    impl SerializedPublicKey {
        /// Constructs a key from its 33-byte serialization, checking the prefix byte.
        pub fn new(data: [u8; 33]) -> Result<Self, FromSliceError> {
            match data[0] {
                0x02 | 0x03 => Ok(Self(data)),
                b => Err(FromSliceError::InvalidPrefix(b)),
            }
        }

        /// Constructs a key from a 33-byte slice, checking the prefix byte.
        pub fn from_slice(data: &[u8]) -> Result<Self, FromSliceError> {
            let data = <[u8; 33]>::try_from(data)
                .map_err(|_| FromSliceError::InvalidLength(data.len()))?;
            Self::new(data)
        }

        /// Returns the serialization of the key as an array.
        pub fn to_bytes(self) -> [u8; 33] { self.0 }

        /// Returns the HASH160 of the serialized key.
        pub fn pubkey_hash(&self) -> PubkeyHash { PubkeyHash::hash(&self.0) }

        /// Returns the x-only key (dropping the parity).
        pub fn x_only(&self) -> SerializedXOnlyPublicKey {
            let mut data = [0u8; 32];
            data.copy_from_slice(&self.0[1..]);
            SerializedXOnlyPublicKey(data)
        }
    }

    impl From<SerializedPublicKey> for PubkeyHash {
        fn from(pk: SerializedPublicKey) -> Self { pk.pubkey_hash() }
    }

    impl fmt::Debug for SerializedPublicKey {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::Display::fmt(self, f) }
    }

    impl fmt::Display for SerializedPublicKey {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            self.0.iter().try_for_each(|b| write!(f, "{:02x}", b))
        }
    }

    /// An x-only (BIP-340) public key, in its 32-byte serialized form.
    ///
    /// **The key is not validated to be a point on the secp256k1 curve.**
    #[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct SerializedXOnlyPublicKey([u8; 32]);

    impl SerializedXOnlyPublicKey {
        /// Constructs a key from its 32-byte serialization.
        pub fn new(data: [u8; 32]) -> Self { Self(data) }

        /// Constructs a key from a 32-byte slice.
        pub fn from_slice(data: &[u8]) -> Result<Self, XOnlyFromSliceError> {
            <[u8; 32]>::try_from(data)
                .map(Self)
                .map_err(|_| XOnlyFromSliceError::InvalidLength(data.len()))
        }

        /// Returns the 32-byte serialization of the key.
        pub fn serialize(&self) -> [u8; 32] { self.0 }
    }

    impl fmt::Debug for SerializedXOnlyPublicKey {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::Display::fmt(self, f) }
    }

    impl fmt::Display for SerializedXOnlyPublicKey {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            self.0.iter().try_for_each(|b| write!(f, "{:02x}", b))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::SortedMultiVec;
    use crate::{Legacy, MiniscriptKey, Threshold};

    // BIP-67 test vector #3  (serialized compressed public keys)
    const VECTORS: &[(&str, &str)] = &[
        (
            "030000000000000000000000000000000000004141414141414141414141414141",
            "e36679267fe621c5cdcbfba602905d937f28e9a2",
        ),
        (
            "020000000000000000000000000000000000004141414141414141414141414141",
            "f84b698f082a9e57a74ef21db27e8241ae563c30",
        ),
        (
            "020000000000000000000000000000000000004141414141414141414141414140",
            "ef84f3f3a10a62ce60569efd5b48739dd86cfab3",
        ),
        (
            "030000000000000000000000000000000000004141414141414141414141414140",
            "82a5e0b28dbbf34c7ebe065a4521d07acc963738",
        ),
    ];

    #[test]
    fn test_serde() {
        for (hex_pk, hex_pubkey_hash) in VECTORS {
            let data = hex::decode_to_vec(hex_pk).unwrap();
            let pk = PublicKey::from_slice(&data).unwrap();
            assert_eq!(&pk.to_bytes().as_slice(), &data);
            assert!(!pk.is_uncompressed());
            assert!(!pk.is_x_only_key());
            assert_eq!(&pk.pubkey_hash().to_string(), hex_pubkey_hash);
            assert_eq!(sort_key(&pk).as_slice(), &data);

            let xonly = to_x_only(pk);
            let xonly_bytes = xonly.serialize();
            assert_eq!(xonly_bytes.as_slice(), &data[1..]);
            assert!(!xonly.is_uncompressed());
            assert!(xonly.is_x_only_key());
            assert_eq!(XOnlyPublicKey::from_slice(&xonly_bytes), Ok(xonly));
        }
    }

    #[test]
    fn test_errors() {
        // Compressed keys must start with 02, 03 and have 33 bytes
        assert!(PublicKey::from_slice(&[0u8; 33]).is_err());
        assert!(PublicKey::from_slice(&[1u8; 33]).is_err());
        assert!(PublicKey::from_slice(&[2u8; 32]).is_err());
        assert!(PublicKey::from_slice(&[3u8; 32]).is_err());
        assert!(PublicKey::from_slice(&[4u8; 33]).is_err());

        // X-Only keys must have 32 bytes
        assert!(XOnlyPublicKey::from_slice(&[0u8; 33]).is_err());
        assert!(XOnlyPublicKey::from_slice(&[1u8; 33]).is_err());
    }

    #[test]
    fn test_multisig() {
        let pks = VECTORS
            .iter()
            .map(|(hex, _)| PublicKey::from_slice(&hex::decode_to_vec(hex).unwrap()).unwrap())
            .collect::<Vec<_>>();
        let script = SortedMultiVec::<PublicKey, Legacy>::new(Threshold::new(2, pks).unwrap())
            .unwrap()
            .encode();
        assert_eq!(script.to_hex_string(), "522102000000000000000000000000000000000000414141414141414141414141414021020000000000000000000000000000000000004141414141414141414141414141210300000000000000000000000000000000000041414141414141414141414141402103000000000000000000000000000000000000414141414141414141414141414154ae")
    }
}
