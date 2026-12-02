// SPDX-License-Identifier: CC0-1.0

// Some helpers are only used for satisfaction, which requires `secp256k1`.

#[cfg(feature = "secp256k1")]
use core::convert::TryFrom;

#[cfg(feature = "secp256k1")]
use bitcoin::constants::MAX_SCRIPT_ELEMENT_SIZE;
use bitcoin::hashes::Hash;
#[cfg(feature = "secp256k1")]
use bitcoin::script::{PushBytes, ScriptBuf};
use bitcoin::{script, PubkeyHash};

use crate::miniscript::context;
#[cfg(feature = "secp256k1")]
use crate::miniscript::satisfy::Placeholder;
#[cfg(feature = "secp256k1")]
use crate::prelude::*;
#[cfg(feature = "secp256k1")]
use crate::MiniscriptKey;
use crate::{pubkey, ScriptContext, ToPublicKey};
pub(crate) fn varint_len(n: usize) -> usize { bitcoin::VarInt(n as u64).size() }

#[cfg(feature = "secp256k1")]
pub(crate) trait ItemSize {
    fn size(&self) -> usize;
}

#[cfg(feature = "secp256k1")]
impl<Pk: MiniscriptKey> ItemSize for Placeholder<Pk> {
    fn size(&self) -> usize {
        match self {
            Placeholder::Pubkey(_, size) => *size,
            Placeholder::PubkeyHash(_, size) => *size,
            Placeholder::EcdsaSigPk(_) | Placeholder::EcdsaSigPkHash(_) => 73,
            Placeholder::SchnorrSigPk(_, _, size) | Placeholder::SchnorrSigPkHash(_, _, size) => {
                size + 1
            } // +1 for the OP_PUSH
            Placeholder::HashDissatisfaction
            | Placeholder::Sha256Preimage(_)
            | Placeholder::Hash256Preimage(_)
            | Placeholder::Ripemd160Preimage(_)
            | Placeholder::Hash160Preimage(_) => 33,
            Placeholder::PushOne => 2, // On legacy this should be 1 ?
            Placeholder::PushZero => 1,
            Placeholder::TapScript(s) => s.len() + varint_len(s.len()),
            Placeholder::TapControlBlock(cb) => {
                let block_len = cb.serialize().len();
                block_len + varint_len(block_len)
            }
        }
    }
}

#[cfg(feature = "secp256k1")]
impl ItemSize for Vec<u8> {
    fn size(&self) -> usize { self.len() }
}

// Helper function to calculate witness size
#[cfg(feature = "secp256k1")]
pub(crate) fn witness_size<T: ItemSize>(wit: &[T]) -> usize {
    wit.iter().map(T::size).sum::<usize>() + varint_len(wit.len())
}

#[cfg(feature = "secp256k1")]
pub(crate) fn witness_to_scriptsig(witness: &[Vec<u8>]) -> ScriptBuf {
    let mut b = script::Builder::new();
    for (i, wit) in witness.iter().enumerate() {
        if let Ok(n) = script::read_scriptint(wit) {
            b = b.push_int(n);
        } else {
            if i != witness.len() - 1 {
                assert!(wit.len() < 73, "All pushes in miniscript are < 73 bytes");
            } else {
                assert!(wit.len() <= MAX_SCRIPT_ELEMENT_SIZE, "P2SH redeem script is <= 520 bytes");
            }
            let push = <&PushBytes>::try_from(wit.as_slice()).expect("checked above");
            b = b.push_slice(push)
        }
    }
    b.into_script()
}

// trait for pushing key that depend on context
pub(crate) trait MsKeyBuilder {
    /// Serialize the key as bytes based on script context. Used when encoding miniscript into bitcoin script
    fn push_ms_key<Pk, Ctx>(self, key: &Pk) -> Self
    where
        Pk: ToPublicKey,
        Ctx: ScriptContext;

    /// Serialize the key hash as bytes based on script context. Used when encoding miniscript into bitcoin script
    fn push_ms_key_hash<Pk, Ctx>(self, key: &Pk) -> Self
    where
        Pk: ToPublicKey,
        Ctx: ScriptContext;
}

impl MsKeyBuilder for script::Builder {
    fn push_ms_key<Pk, Ctx>(self, key: &Pk) -> Self
    where
        Pk: ToPublicKey,
        Ctx: ScriptContext,
    {
        match Ctx::sig_type() {
            context::SigType::Ecdsa => pubkey::push_key(self, &key.to_public_key()),
            context::SigType::Schnorr => self.push_slice(key.to_x_only_pubkey().serialize()),
        }
    }

    #[inline(never)]
    fn push_ms_key_hash<Pk, Ctx>(self, key: &Pk) -> Self
    where
        Pk: ToPublicKey,
        Ctx: ScriptContext,
    {
        match Ctx::sig_type() {
            context::SigType::Ecdsa => self.push_slice(key.to_public_key().pubkey_hash()),
            context::SigType::Schnorr => {
                self.push_slice(PubkeyHash::hash(&key.to_x_only_pubkey().serialize()))
            }
        }
    }
}
