//! The reference vectors, and everything that must be refused.

extern crate std;

use super::*;
use alloc::string::{String, ToString};
use alloc::{format, vec};
use serde_json::{json, Map, Value};
use std::{env, fs};

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/v1.json");

/// Cosigner `n` of the vectors: 64 times the byte `n + 1`.
fn seed(n: u8) -> [u8; 64] {
    [n + 1; 64]
}

fn key(n: u8) -> BackupKey {
    BackupKey::from_seed(&seed(n)).unwrap()
}

fn vectors() -> Value {
    serde_json::from_str(&fs::read_to_string(VECTORS).unwrap()).unwrap()
}

/// A policy of the vectors: a real `Z48P` export, which the code of zcash/librustzcash#3852
/// (not merged yet) accepts.
fn policy(name: &str) -> Vec<u8> {
    let policies = vectors();
    let policy = policies["policies"][name].as_str().unwrap();
    hex::decode(policy).unwrap()
}

const GROUP: &str = "2 of 3";
const EASIER: &str = "2 of 3, threshold lowered to 1";
const REPLACED: &str = "2 of 3, key of the third cosigner replaced";
const EXCHANGED: &str = "2 of 3, second and third cosigners exchanged";
const LARGE: &str = "11 of 20";

fn approvals(policy: &[u8], positions: &[u8]) -> Vec<Approval> {
    positions
        .iter()
        .map(|n| key(*n).approve(policy, *n))
        .collect()
}

fn backup(policy: &[u8], positions: &[u8]) -> Vec<u8> {
    seal(policy, &approvals(policy, positions)).unwrap()
}

/// A file made by someone who holds these approvals, with any content.
fn forged(digest: &Digest, approvals: &[Approval], content: &[u8]) -> Vec<u8> {
    write(digest, &approvals.iter().collect::<Vec<_>>(), content).unwrap()
}

/// `file` with another body, and a correct check.
fn altered(file: &[u8], change: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut body = file[..file.len() - CHECK_LENGTH].to_vec();
    change(&mut body);
    finished(body)
}

/// The cases that a reader must refuse: what is wrong, whose seed, the file, the reason.
fn refused() -> Vec<(&'static str, u8, Vec<u8>, Error)> {
    let group = policy(GROUP);
    let easier = policy(EASIER);
    let given = approvals(&group, &[0, 1, 2]);
    let file = backup(&group, &[0, 1, 2]);
    let approved = digest(&group);
    // The approvals of the real group, presented as those of another policy.
    let reused: Vec<_> = given
        .iter()
        .map(|approval| Approval {
            digest: digest(&easier),
            ..approval.clone()
        })
        .collect();
    // The first cosigner never gave its approval: someone made one up.
    let mut made_up = given.clone();
    made_up[0] = key(8).approve(&group, 0);
    // The second cosigner's approval, at the place of the first.
    let mut misplaced = given.clone();
    misplaced[0].value = given[1].value.clone();
    let count = BACKUP.len() + 32;

    vec![
        ("one bit is wrong", 0, damaged(&file, 200), Error::Damaged),
        (
            "the end is missing",
            0,
            file[..file.len() - 1].to_vec(),
            Error::Damaged,
        ),
        (
            "a byte follows the end",
            0,
            [&file[..], &[0]].concat(),
            Error::Damaged,
        ),
        (
            "version 2",
            0,
            altered(&file, |body| body[4] = 2),
            Error::Version,
        ),
        (
            "an approval instead of a backup",
            0,
            given[0].encode().to_vec(),
            Error::Unknown,
        ),
        ("the seed of someone else", 8, file.clone(), Error::NotOurs),
        (
            "a cosigner whose approval is not in the file",
            1,
            backup(&group, &[0, 2]),
            Error::NotOurs,
        ),
        (
            "an approval made up for a cosigner who refused",
            0,
            seal(&group, &made_up).unwrap(),
            Error::NotOurs,
        ),
        (
            "the approval of a cosigner at the place of another",
            0,
            seal(&group, &misplaced).unwrap(),
            Error::NotOurs,
        ),
        (
            "threshold lowered to 1, under the digest that was approved",
            0,
            forged(&approved, &given, &easier),
            Error::NotApproved,
        ),
        (
            "a key replaced, under the digest that was approved",
            0,
            forged(&approved, &given, &policy(REPLACED)),
            Error::NotApproved,
        ),
        (
            "two cosigners exchanged, under the digest that was approved",
            0,
            forged(&approved, &given, &policy(EXCHANGED)),
            Error::NotApproved,
        ),
        (
            "threshold lowered to 1, with the approvals of the real group",
            0,
            seal(&easier, &reused).unwrap(),
            Error::NotOurs,
        ),
        (
            "no opener",
            0,
            altered(&file, |body| {
                body[count] = 0;
                body.drain(count + 1..count + 4 + 96);
            }),
            Error::Malformed,
        ),
        (
            "openers out of order",
            0,
            altered(&file, |body| body.swap(count + 1, count + 2)),
            Error::Malformed,
        ),
        (
            "an opener twice",
            0,
            altered(&file, |body| body[count + 2] = 0),
            Error::Malformed,
        ),
        (
            "an opener at position 20",
            0,
            altered(&file, |body| body[count + 3] = 20),
            Error::Malformed,
        ),
        (
            "more openers than the file has room for",
            0,
            altered(&file, |body| body[count] = 20),
            Error::Malformed,
        ),
        (
            "nothing after the locks",
            0,
            altered(&file, |body| body.truncate(count + 4 + 96)),
            Error::Malformed,
        ),
    ]
}

fn damaged(file: &[u8], at: usize) -> Vec<u8> {
    let mut copy = file.to_vec();
    copy[at] ^= 1 << (at % 8);
    copy
}

/// All that the vector file holds, from its policies.
fn expected(policies: &Value) -> Value {
    let groups: Vec<Value> = [
        (GROUP, vec![vec![0, 1, 2], vec![0, 2], vec![1]]),
        (LARGE, vec![(0..20).collect()]),
    ]
    .iter()
    .map(|(name, files)| {
        let bytes = hex::decode(policies[name].as_str().unwrap()).unwrap();
        let all: Vec<u8> = files[0].clone();
        json!({
            "policy": name,
            "digest": hex::encode(digest(&bytes)),
            "approvals": approvals(&bytes, &all)
                .iter()
                .map(|approval| hex::encode(&approval.encode()[..]))
                .collect::<Vec<_>>(),
            "backups": files
                .iter()
                .map(|openers| json!({
                    "openers": openers,
                    "file": hex::encode(backup(&bytes, openers)),
                }))
                .collect::<Vec<_>>(),
        })
    })
    .collect();
    let refused: Vec<Value> = refused()
        .into_iter()
        .map(|(why, seed, file, error)| {
            json!({
                "why": why,
                "seed_byte": seed + 1,
                "error": format!("{error:?}"),
                "file": hex::encode(file),
            })
        })
        .collect();
    let mut all = Map::new();
    all.insert(
        "format".into(),
        "ZIP 48 policy backup, version 1, draft".into(),
    );
    all.insert(
        "seeds".into(),
        "the wallet of the cosigner at position i has the seed made of 64 times the byte i + 1, and uses its account 0; in \"refused\", seed_byte gives the seed to try, and the file must be refused".into(),
    );
    all.insert("policies".into(), policies.clone());
    all.insert(
        "approval_keys".into(),
        (0..3)
            .map(|n| hex::encode(&key(n).0[..]))
            .collect::<Vec<_>>()
            .into(),
    );
    all.insert("groups".into(), groups.into());
    all.insert("refused".into(), refused.into());
    Value::Object(all)
}

/// Version 1 never changes: a file made today must open for ever. If this test fails, the
/// backups that already exist are lost. (`UPDATE_VECTORS=1` writes the file, as long as the
/// format is a draft.)
#[test]
fn the_vectors_hold() {
    let policies = vectors()["policies"].clone();
    let expected = expected(&policies);
    if env::var_os("UPDATE_VECTORS").is_some() {
        let mut text = serde_json::to_string_pretty(&expected).unwrap();
        text.push('\n');
        fs::write(VECTORS, text).unwrap();
    }
    assert_eq!(vectors(), expected);
}

#[test]
fn every_cosigner_opens_any_copy() {
    for (name, count) in [(GROUP, 3), (LARGE, 20)] {
        let policy = policy(name);
        let openers: Vec<u8> = (0..count).collect();
        let file = backup(&policy, &openers);
        let locks = openers.len();
        assert_eq!(
            file.len(),
            8 + 32 + 1 + locks + 32 * locks + policy.len() + 16 + 4
        );
        for position in &openers {
            let restored = open(&key(*position), &file).unwrap();
            assert_eq!(restored.policy, policy);
            assert_eq!(restored.position, *position);
            assert_eq!(restored.openers, openers);
        }
    }
    assert_eq!(backup(&policy(GROUP), &[0, 1, 2]).len(), 429);
}

/// The wallet of a cosigner does not know this format: the others do without it.
#[test]
fn a_cosigner_alone_can_make_its_backup() {
    let policy = policy(GROUP);
    let file = backup(&policy, &[1]);
    let restored = open(&key(1), &file).unwrap();
    assert_eq!((restored.position, &restored.openers[..]), (1, &[1][..]));
    assert_eq!(restored.policy, policy);
    for other in [0, 2, 8] {
        assert_eq!(open(&key(other), &file), Err(Error::NotOurs));
    }
}

#[test]
fn a_wallet_can_hold_two_places() {
    let policy = policy(GROUP);
    let both = [key(0).approve(&policy, 0), key(0).approve(&policy, 2)];
    assert!(both[0].value != both[1].value);
    let file = seal(&policy, &both).unwrap();
    assert_eq!(open(&key(0), &file).unwrap().openers, [0, 2]);
}

#[test]
fn what_must_be_refused() {
    for (why, seed, file, error) in refused() {
        assert_eq!(open(&key(seed), &file).unwrap_err(), error, "{why}");
    }
    // The same files made as they should be: these openers have nothing against them.
    let group = policy(GROUP);
    let given = approvals(&group, &[0, 1, 2]);
    let file = forged(&digest(&group), &given, &group);
    assert_eq!(file, backup(&group, &[0, 1, 2]));
    let mut made_up = given;
    made_up[0] = key(8).approve(&group, 0);
    let file = seal(&group, &made_up).unwrap();
    assert_eq!(open(&key(1), &file).unwrap().policy, group);
}

/// One wrong bit anywhere, or a cut anywhere: never taken for something else.
#[test]
fn a_damaged_copy_is_recognized() {
    let group = policy(GROUP);
    let approval = key(0).approve(&group, 0).encode();
    let file = backup(&group, &[0, 1, 2]);
    let expected = |at: usize| match at {
        0..=3 => Error::Unknown,
        4..=7 => Error::Version,
        _ => Error::Damaged,
    };
    for at in 0..file.len() {
        let error = open(&key(0), &damaged(&file, at)).unwrap_err();
        assert_eq!(error, expected(at), "{at}");
        assert_eq!(
            open(&key(0), &file[..at]).unwrap_err(),
            expected(at),
            "{at}"
        );
    }
    for at in 0..approval.len() {
        let error = Approval::decode(&damaged(&approval, at)).unwrap_err();
        assert_eq!(error, expected(at), "{at}");
        let error = Approval::decode(&approval[..at]).unwrap_err();
        assert_eq!(error, expected(at), "{at}");
    }
}

/// Records with a correct check, cut or changed anywhere before it.
#[test]
fn nothing_else_opens_or_panics() {
    let group = policy(GROUP);
    let file = backup(&group, &[0, 1, 2]);
    let approval = key(0).approve(&group, 0).encode();
    for at in BACKUP.len()..file.len() - CHECK_LENGTH {
        let cut = altered(&file, |body| body.truncate(at));
        assert!(open(&key(0), &cut).is_err(), "{at}");
        for bit in 0..8 {
            let changed = altered(&file, |body| body[at] ^= 1 << bit);
            for reader in 0..3 {
                assert!(open(&key(reader), &changed).is_err(), "{at} {bit}");
            }
        }
    }
    let length = approval.len() - CHECK_LENGTH;
    for at in APPROVAL.len()..length {
        let cut = altered(&approval, |body| body.truncate(at));
        assert_eq!(Approval::decode(&cut), Err(Error::Malformed), "{at}");
    }
    let longer = altered(&approval, |body| body.push(0));
    assert_eq!(Approval::decode(&longer), Err(Error::Malformed));
    let too_far = altered(&approval, |body| body[40] = 20);
    assert_eq!(Approval::decode(&too_far), Err(Error::Malformed));
    let last = altered(&approval, |body| body[40] = 19);
    assert_eq!(Approval::decode(&last).unwrap().position(), 19);
}

#[test]
fn approvals_must_agree() {
    let group = policy(GROUP);
    let given = approvals(&group, &[0, 1, 2]);
    let sealed = seal(&group, &given).unwrap();
    // In any order, and received twice: the same file.
    let mut twice = given.clone();
    twice.extend(given.iter().rev().cloned());
    twice.swap(0, 2);
    assert_eq!(seal(&group, &twice).unwrap(), sealed);
    // As they come from the others.
    let received: Vec<_> = given
        .iter()
        .map(|approval| Approval::decode(&approval.encode()).unwrap())
        .collect();
    assert!(received == given);
    assert_eq!(seal(&group, &received).unwrap(), sealed);

    twice[1] = key(8).approve(&group, 1);
    assert_eq!(seal(&group, &twice), Err(Error::Conflict(1)));
    assert_eq!(seal(&group, &[]), Err(Error::NoApproval));
    for other in [EASIER, REPLACED, EXCHANGED] {
        let mut mixed = given.clone();
        mixed[2] = key(2).approve(&policy(other), 2);
        assert_eq!(seal(&group, &mixed), Err(Error::OtherPolicy(2)), "{other}");
    }
    let too_far = key(0).approve(&group, 20);
    assert_eq!(seal(&group, &[too_far]), Err(Error::Malformed));
}

/// Whoever finds the file learns who can open it by position, and nothing of the group.
#[test]
fn a_backup_says_nothing_to_a_stranger() {
    let group = policy(GROUP);
    let given = approvals(&group, &[0, 1, 2]);
    let file = seal(&group, &given).unwrap();
    let holds = |part: &[u8]| file.windows(part.len()).any(|window| window == part);
    for part in group.windows(8).chain(given.iter().map(|a| &a.value[..8])) {
        assert!(!holds(part));
    }
    // Two files of the same group with other openers share no lock.
    let two = seal(&group, &given[..2]).unwrap();
    let locks = |file: &[u8], count: usize| -> Vec<Vec<u8>> {
        file[41 + count..][..32 * count]
            .chunks(32)
            .map(<[u8]>::to_vec)
            .collect()
    };
    let (two, three) = (locks(&two, 2), locks(&file, 3));
    assert!(two.iter().all(|lock| !three.contains(lock)));
    let mask = |a: &[u8], b: &[u8]| a.iter().zip(b).map(|(a, b)| a ^ b).collect::<Vec<_>>();
    assert_ne!(mask(&two[0], &three[0]), mask(&two[1], &three[1]));
    assert_eq!(format!("{:?}", given[1]), "Approval { position: 1, .. }");
}

/// The example of SLIP-21, with its first label.
#[test]
fn the_key_follows_slip_21() {
    let seed = hex::decode(
        "c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f\
         74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8",
    )
    .unwrap();
    let key = slip21(&seed, b"SLIP-0021");
    assert_eq!(
        hex::encode(&key[..]),
        "1d065e3ac1bbe5c7fad32cf2305f7d709dc070d672044a19e610c77cdf33de0d"
    );
    let own = slip21(&seed, SLIP21_LABEL);
    let policy = policy(GROUP);
    let derived = BackupKey::from_slip21_key(*own).approve(&policy, 0);
    assert!(derived == BackupKey::from_seed(&seed).unwrap().approve(&policy, 0));
    for (length, good) in [
        (0, false),
        (31, false),
        (32, true),
        (252, true),
        (253, false),
    ] {
        assert_eq!(
            BackupKey::from_seed(&vec![7; length]).is_ok(),
            good,
            "{length}"
        );
    }
}

#[test]
fn errors_speak_to_people() {
    let said: Vec<String> = [
        Error::Seed,
        Error::Unknown,
        Error::Version,
        Error::Damaged,
        Error::Malformed,
        Error::NotOurs,
        Error::NotApproved,
        Error::NoApproval,
        Error::OtherPolicy(1),
        Error::Conflict(1),
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    for (n, text) in said.iter().enumerate() {
        assert!(!text.is_empty() && !said[..n].contains(text), "{text}");
    }
}
