//! Backup of the policy of a Zcash post-quantum multisig group ([ZIP 48], Revision 1).
//!
//! In a 2-of-3 group, two seeds are not enough to spend: a spend has to show all three public
//! keys, and no cosigner can derive the keys of the others. Each one has to keep the policy
//! next to its seed. ZIP 48 encodes that policy (`Z48P`) and leaves two questions open: what
//! the backup looks like, and how a wallet restored from its seed knows that a policy is the
//! one its user accepted.
//!
//! This crate answers both with one file:
//! - any cosigner who approved the policy opens it with its seed alone, whoever kept the
//!   copy, and without asking anyone;
//! - a policy with another threshold, key or order does not open, even if another cosigner
//!   made the file;
//! - anyone else learns the network, the size of the group and the positions that the file
//!   lists, but not the keys, the fingerprints or the address.
//!
//! The format is described in `FORMAT.md`. The crate knows nothing of what is inside the
//! policy: decoding it and the other checks of ZIP 48 are for the wallet.
//!
//! ```
//! # let (alice, bob, policy) = ([1; 64], [2; 64], b"a Z48P export with every origin");
//! use zip48_backup::{open, seal, Approval, BackupKey};
//!
//! // Setup. Each wallet checks the policy as ZIP 48 asks, its user compares it with the
//! // other cosigners, and only then does it give its approval, over a private channel.
//! let from_alice = BackupKey::from_seed(&alice)?.approve(policy, 0).encode();
//! let from_bob = BackupKey::from_seed(&bob)?.approve(policy, 1).encode();
//!
//! // Each wallet makes the file and opens it with its own seed. Then the users check that
//! // they have the same one: it opens for both.
//! let approvals = [Approval::decode(&from_alice)?, Approval::decode(&from_bob)?];
//! let file = seal(policy, &approvals)?;
//!
//! // Restoration, years later: Bob's seed and anyone's copy.
//! let restored = open(&BackupKey::from_seed(&bob)?, &file)?;
//! assert_eq!(restored.policy, policy);
//! assert_eq!(restored.position, 1);
//! # Ok::<(), zip48_backup::Error>(())
//! ```
//!
//! [ZIP 48]: https://zips.z.cash/zip-0048

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::vec::Vec;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use core::fmt;
use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::Zeroizing;

/// Most cosigners that ZIP 48 allows in a group.
pub const MAX_COSIGNERS: usize = 20;

/// Label of the key of SLIP-21 from which a wallet makes its approvals.
pub const SLIP21_LABEL: &[u8] = b"ZIP-0048 policy backup";

/// Name of a record, then its version (1) in four bytes, the lowest first, as in ZIP 48.
type Header = [u8; 8];
const APPROVAL: Header = *b"Z48A\x01\0\0\0";
const BACKUP: Header = *b"Z48S\x01\0\0\0";

/// Personalizations of BLAKE2b.
const DIGEST: &[u8; 16] = b"ZcashZIP48BkDig1";
const VALUE: &[u8; 16] = b"ZcashZIP48BkApp1";
const KEY: &[u8; 16] = b"ZcashZIP48BkKey1";
const LOCK: &[u8; 16] = b"ZcashZIP48BkLck1";
const CHECK: &[u8; 16] = b"ZcashZIP48BkChk1";

const CHECK_LENGTH: usize = 4;
const TAG_LENGTH: usize = 16;

type Digest = [u8; 32];
type Secret = Zeroizing<[u8; 32]>;

/// Why an approval or a backup is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A seed has 32 to 252 bytes (ZIP 32).
    Seed,
    /// Not the kind of record that was expected.
    Unknown,
    /// A version that this crate does not know.
    Version,
    /// The record was altered or cut: use another copy.
    Damaged,
    /// The record is intact, but does not follow the format.
    Malformed,
    /// The backup holds no approval of this wallet: it is the backup of a group of others,
    /// this cosigner never gave its approval, or someone altered this copy on purpose. In
    /// that last case another copy opens.
    NotOurs,
    /// Someone who knows the group put into the file a policy that this wallet did not
    /// approve. Do not use it.
    NotApproved,
    /// No approval was given to make a backup.
    NoApproval,
    /// The approval of the cosigner at this position is for other bytes than this policy:
    /// either the cosigners do not agree, or their exports do not hold the same keys.
    OtherPolicy(u8),
    /// Two different approvals for this position.
    Conflict(u8),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Seed => f.write_str("a seed has 32 to 252 bytes"),
            Self::Unknown => f.write_str("this is not the expected record"),
            Self::Version => f.write_str("this version of the format is not supported"),
            Self::Damaged => f.write_str("this copy is damaged: use another one"),
            Self::Malformed => f.write_str("this record does not follow the format"),
            Self::NotOurs => {
                f.write_str("this backup is not for this wallet, or this copy was altered")
            }
            Self::NotApproved => f.write_str("this wallet never approved this policy"),
            Self::NoApproval => f.write_str("a backup needs at least one approval"),
            Self::OtherPolicy(position) => {
                write!(
                    f,
                    "the approval at position {position} is for another policy or another export"
                )
            }
            Self::Conflict(position) => {
                write!(f, "two different approvals for position {position}")
            }
        }
    }
}

impl core::error::Error for Error {}

fn blake2b(personalization: &[u8; 16], parts: &[&[u8]]) -> Secret {
    let mut state = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(personalization)
        .to_state();
    for part in parts {
        state.update(part);
    }
    let mut out = Zeroizing::new([0; 32]);
    out.copy_from_slice(state.finalize().as_bytes());
    out
}

fn xor(a: &[u8; 32], b: &[u8; 32]) -> Secret {
    let mut out = Zeroizing::new(*a);
    for (byte, other) in out.iter_mut().zip(b) {
        *byte ^= other;
    }
    out
}

/// What an approval and a backup are bound to: every byte of the policy, so the threshold
/// and each key with its owner and its place. To compare between cosigners at setup.
pub fn digest(policy: &[u8]) -> [u8; 32] {
    *blake2b(DIGEST, &[policy])
}

/// Ends a record with its check.
fn finished(mut record: Vec<u8>) -> Vec<u8> {
    let check = blake2b(CHECK, &[&record]);
    record.extend_from_slice(&check[..CHECK_LENGTH]);
    record
}

/// A record without its check, once verified.
fn intact<'a>(record: &'a [u8], header: &Header) -> Result<&'a [u8], Error> {
    if !record.starts_with(&header[..4]) {
        return Err(Error::Unknown);
    }
    if !record.starts_with(header) {
        return Err(Error::Version);
    }
    let (body, check) = record
        .split_last_chunk::<CHECK_LENGTH>()
        .ok_or(Error::Damaged)?;
    if blake2b(CHECK, &[body])[..CHECK_LENGTH] != check[..] {
        return Err(Error::Damaged);
    }
    Ok(body)
}

/// The key of SLIP-21 at `m/label`.
fn slip21(seed: &[u8], label: &[u8]) -> Secret {
    let node = |key: &[u8], message: &[&[u8]]| {
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key).expect("any length suits HMAC");
        for part in message {
            mac.update(part);
        }
        let mut node = Zeroizing::new([0; 64]);
        node.copy_from_slice(&mac.finalize().into_bytes());
        node
    };
    // The first half of a node gives its children, the second half is its key.
    let master = node(b"Symmetric key seed", &[seed]);
    let child = node(&master[..32], &[&[0], label]);
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&child[32..]);
    key
}

/// The key from which a wallet makes its approvals. A secret, to be derived again from the
/// seed whenever it is needed.
pub struct BackupKey(Secret);

impl BackupKey {
    /// From the wallet's seed, the one of ZIP 32: the key of SLIP-21 at
    /// `m/"ZIP-0048 policy backup"`.
    pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        if !(32..=252).contains(&seed.len()) {
            return Err(Error::Seed);
        }
        Ok(Self(slip21(seed, SLIP21_LABEL)))
    }

    /// From that key, for a device that derives it and does not give its seed.
    pub fn from_slip21_key(key: [u8; 32]) -> Self {
        Self(Zeroizing::new(key))
    }

    /// The approval of `policy` by the cosigner at `position` (from 0), which must be a
    /// place of this wallet: the origin there carries the fingerprint of its seed. A wallet
    /// that holds several places gives one approval for each.
    ///
    /// Only once the wallet made the checks of ZIP 48 and its user compared the policy with
    /// the other cosigners. An approval never expires: given too early, it would let someone
    /// bring back a policy that was refused as if it were the backup of the real one.
    pub fn approve(&self, policy: &[u8], position: u8) -> Approval {
        self.approval(&digest(policy), position)
    }

    fn approval(&self, digest: &Digest, position: u8) -> Approval {
        Approval {
            digest: *digest,
            position,
            value: blake2b(VALUE, &[&self.0[..], digest, &[position]]),
        }
    }
}

/// What a cosigner gives to the others once its user approved the policy. It is good for
/// that policy only. Whoever reads it can open the backup, so it takes a private channel.
#[derive(Clone, PartialEq, Eq)]
pub struct Approval {
    digest: Digest,
    position: u8,
    value: Secret,
}

/// Without its value, so that no log ever holds it.
impl fmt::Debug for Approval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Approval")
            .field("position", &self.position)
            .finish_non_exhaustive()
    }
}

impl Approval {
    /// Place of the cosigner in the policy, from 0.
    pub fn position(&self) -> u8 {
        self.position
    }

    /// The record to send, 77 bytes.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let record = [
            &APPROVAL[..],
            &self.digest,
            &[self.position],
            &self.value[..],
        ];
        Zeroizing::new(finished(record.concat()))
    }

    /// Reads the record of another cosigner. Nothing tells here whether its value is right:
    /// a false one makes a backup that does not open for that cosigner. Only a comparison of
    /// the files between the cosigners shows it.
    pub fn decode(record: &[u8]) -> Result<Self, Error> {
        let fields = &intact(record, &APPROVAL)?[APPROVAL.len()..];
        let (digest, rest) = fields.split_first_chunk().ok_or(Error::Malformed)?;
        let (position, value) = rest.split_first().ok_or(Error::Malformed)?;
        if usize::from(*position) >= MAX_COSIGNERS {
            return Err(Error::Malformed);
        }
        Ok(Self {
            digest: *digest,
            position: *position,
            value: Zeroizing::new(value.try_into().map_err(|_| Error::Malformed)?),
        })
    }
}

fn cipher(key: &Secret) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new((&**key).into())
}

/// The backup of `policy`, a `Z48P` export with every origin, that each cosigner whose
/// approval is given will open. The same approvals make the same file, in any order.
///
/// Best with the approval of every cosigner: then any copy serves all of them. If the
/// wallet of one of them does not know this format, the others still make a file for
/// themselves. A wallet must always count its own approval. Before it relies on the file, it
/// must open it with its own seed and decode the policy that comes out: nothing here looks
/// at those bytes. Nor does this crate know the size of the group: before calling this,
/// refuse an approval whose position is not in the policy.
///
/// Before the first address is given out, the users check that they all have the same file.
/// It is the only way to know that it opens for each of them.
pub fn seal(policy: &[u8], approvals: &[Approval]) -> Result<Vec<u8>, Error> {
    let digest = digest(policy);
    let mut approvals: Vec<_> = approvals.iter().collect();
    approvals.sort_by_key(|approval| approval.position);
    approvals.dedup();
    if approvals.is_empty() {
        return Err(Error::NoApproval);
    }
    for approval in &approvals {
        if approval.digest != digest {
            return Err(Error::OtherPolicy(approval.position));
        }
        if usize::from(approval.position) >= MAX_COSIGNERS {
            return Err(Error::Malformed);
        }
    }
    if let Some(pair) = approvals
        .windows(2)
        .find(|pair| pair[0].position == pair[1].position)
    {
        return Err(Error::Conflict(pair[0].position));
    }
    write(&BACKUP, &digest, &approvals, policy)
}

/// The file, for approvals in the order of their positions.
fn write(
    header: &Header,
    digest: &Digest,
    approvals: &[&Approval],
    policy: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut head = [&header[..], digest, &[approvals.len() as u8]].concat();
    head.extend(approvals.iter().map(|approval| approval.position));
    let mut secrets = Zeroizing::new(Vec::with_capacity(32 * approvals.len()));
    for approval in approvals {
        secrets.extend_from_slice(&approval.value[..]);
    }
    let key = blake2b(KEY, &[&head, &secrets]);

    let mut file = head.clone();
    for approval in approvals {
        let lock = xor(&key, &blake2b(LOCK, &[&head, &approval.value[..]]));
        file.extend_from_slice(&lock[..]);
    }
    let payload = Payload {
        msg: policy,
        aad: &file,
    };
    let sealed = cipher(&key)
        .encrypt(&Nonce::default(), payload)
        .map_err(|_| Error::Malformed)?;
    file.extend_from_slice(&sealed);
    Ok(finished(file))
}

/// A policy that this wallet approved, as it was at that time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restored {
    /// The `Z48P` export, to decode and check as ZIP 48 asks.
    pub policy: Vec<u8>,
    /// The place for which this wallet approved it, from 0. The origin there must carry the
    /// fingerprint of this wallet's seed.
    pub position: u8,
    /// The places that the file lists. Only `position` was tried: the others are what the
    /// maker of the file wrote. Never show them as approvals.
    pub openers: Vec<u8>,
}

/// Opens a backup, whoever kept it. What comes out is what this wallet approved: no other
/// cosigner is needed to know it. ZIP 48 still recommends comparing the commitment with them
/// before giving out the address again or using it for change.
///
/// The file cannot tell whether the group was replaced since, or whether it gave out other
/// addresses than those of this export: say so to the user.
pub fn open(key: &BackupKey, file: &[u8]) -> Result<Restored, Error> {
    let body = intact(file, &BACKUP)?;
    let (digest, rest) = body[BACKUP.len()..]
        .split_first_chunk::<32>()
        .ok_or(Error::Malformed)?;
    let (count, rest) = rest.split_first().ok_or(Error::Malformed)?;
    let count = usize::from(*count);
    let (openers, rest) = rest.split_at_checked(count).ok_or(Error::Malformed)?;
    let (locks, sealed) = rest.split_at_checked(32 * count).ok_or(Error::Malformed)?;
    let ordered = openers.windows(2).all(|pair| pair[0] < pair[1]);
    let known = openers
        .last()
        .is_some_and(|last| usize::from(*last) < MAX_COSIGNERS);
    if !ordered || !known || sealed.len() < TAG_LENGTH {
        return Err(Error::Malformed);
    }
    let associated = &body[..body.len() - sealed.len()];
    let head = &associated[..associated.len() - locks.len()];

    for (position, lock) in openers.iter().zip(locks.as_chunks().0) {
        let value = key.approval(digest, *position).value;
        let payload = Payload {
            msg: sealed,
            aad: associated,
        };
        let file_key = xor(&blake2b(LOCK, &[head, &value[..]]), lock);
        if let Ok(policy) = cipher(&file_key).decrypt(&Nonce::default(), payload) {
            // Whoever knows the group can write another policy under this digest.
            if self::digest(&policy) != *digest {
                return Err(Error::NotApproved);
            }
            return Ok(Restored {
                policy,
                position: *position,
                openers: openers.to_vec(),
            });
        }
    }
    Err(Error::NotOurs)
}

#[cfg(test)]
mod tests;
