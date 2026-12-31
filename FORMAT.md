# Policy backup for ZIP 48 post-quantum groups

Draft, version 1. The names of the records, the label and the personalizations
are proposals.

This text answers two points that [ZIP 48] Revision 1 leaves to wallets: the
container of a policy backup, and how a restored wallet authenticates it
([zips#1596]). "MUST", "SHOULD" and "MAY" are to be read as in BCP 14.
"Wallet" stands for whatever holds the seed, hardware signers included.

## What the file does

- A cosigner whose approval is in the file opens it with its seed alone. Any
  intact copy will do, whoever kept it, and no other cosigner takes part.
- What comes out is a policy that the user of that seed accepted at setup.
  Without that seed, nobody can make a file that shows another threshold, key
  or order, not even another cosigner.
- Anyone else learns the network, the size of the group and the positions that
  the file lists, but not the keys, the fingerprints or the address.

The registration proofs of [zips#1601] serve signing. They bind one receiver,
and only the device that made them needs to understand them. A backup has to
work years later on a device of another make, from a copy that someone else
kept. So here every byte is specified, and one value covers the whole export.

## Values

`policy` is a `Z48P` export with every origin. All cosigners use the same one:
the same first child, and the same keys for each of them. Unless they agree on
another, it is the partial export of child 0 alone, with one key for each of
them: the address at child 0 is the only one that this revision of ZIP 48 lets a
wallet give out.

`i` is the position of a cosigner in the policy, from 0, as one byte.
`BLAKE2b-256(p, x)` is unkeyed BLAKE2b with a 32-byte output and
personalization `p`. `||` joins byte strings.

    digest     = BLAKE2b-256("ZcashZIP48BkDig1", policy)
    K_i        = the SLIP-21 key at m/"ZIP-0048 policy backup", from the
                 ZIP 32 seed of cosigner i
    approval_i = BLAKE2b-256("ZcashZIP48BkApp1", K_i || digest || i)

For SLIP-21, the seed is taken as raw bytes, the label is one label of 22 ASCII
bytes, and `K_i` is the last 32 bytes of its node.

`digest` covers the threshold and each key with its owner and its position.
Neither value of ZIP 48 does that alone: the policy identifier leaves out the
keys, and the commitment sorts them.

## Setup

1. Each wallet runs the checks of ZIP 48 on the policy, and its user compares
   it with the other cosigners. Comparing the 32 bytes of `digest` covers what
   the policy identifier and the commitments cover.
2. Only then does the wallet give `approval_i` to the others, for its own
   position, in this record of 77 bytes:

        "Z48A" 01 00 00 00 || digest || i || approval_i || check

   `check` is the first 4 bytes of `BLAKE2b-256("ZcashZIP48BkChk1", x)`, where
   `x` is all that comes before it. A seed that holds several positions gives
   one approval for each.
3. Each wallet makes the file from the approvals it received and its own,
   opens it with its seed, decodes the policy that comes out, and has the user
   store it.
4. The users check that they all have the same file, by its SHA-256 or by
   sending it. The address comes after.

An approval with a wrong name, version, length or `check` MUST be refused. So
MUST one for a position that is not in the policy, one with another `digest`,
and two different ones for the same position. The same approval received twice
counts once. Another `digest` means that the cosigners do not agree on the
policy, or that their exports do not hold the same keys.

Decoding matters because this format carries the bytes of the policy as they
are. `Z48P` gained its `start` field on 22 December 2026 ([zips#1590]) and kept
version 1: a file made from the earlier encoding opens, but a decoder that
follows the current ZIP 48 refuses the policy inside.

Step 4 matters because a wallet can only try its own approval. A false one, sent
by a cosigner or put in its place on the way, makes a file that does not open
for that cosigner, and no other wallet can see it. Each wallet has opened its own
file: if they are all the same, every copy opens for everyone. So a wallet MUST
have its user confirm this before it gives out the first address, unless the
file has a single approval. The user can keep the SHA-256 next to the seed, to
recognize a good copy years later.

An approval never expires. A wallet MUST NOT give one before its user accepted
the policy: a policy that was refused could come back one day as the backup of
the real one. Approvals open the file, so they SHOULD travel on a private and
authenticated channel. Someone who intercepts them can read the policy, not
change it. For the same reason, a wallet SHOULD forget the approvals of the
others once the files are compared, and the file SHOULD NOT be kept where the
approvals were sent.

## File

`m` is the number of approvals and `p_1 < … < p_m` are their positions, one
byte each. The version, 1, is written as in `Z48P`.

    head   = "Z48S" 01 00 00 00 || digest || m || p_1 || … || p_m
    key    = BLAKE2b-256("ZcashZIP48BkKey1",
                         head || approval_p1 || … || approval_pm)
    lock_j = key XOR BLAKE2b-256("ZcashZIP48BkLck1", head || approval_pj)
    sealed = ChaCha20-Poly1305 (RFC 8439) of policy, with this key, a nonce of
             zeros, and head || lock_1 || … || lock_m as associated data
    file   = head || lock_1 || … || lock_m || sealed || check

`check` is computed as for an approval, over all the bytes of the file before
it.

The nonce can be constant: `key` depends on `digest`, so whoever follows this
text never encrypts two policies with it. The same approvals always give the same
file. A 2-of-3 group with one address takes 429 bytes on Testnet and 432 on
Mainnet, whose coin type is one byte longer in each origin.

With the approval of every cosigner, all of them have the same file and any
copy serves everyone. If the wallet of a cosigner does not know this format,
the others make the file without it. A single approval is enough, and then the
file serves that cosigner only.

A file holds one export. New keys at other children make another export, so
other approvals and another file. The first file stays good for its children.

A wallet MUST be able to open the file of 20 cosigners with one key each, about
2.5 kB. It MAY refuse a larger one, and then says that the size is the reason.

## Restoration

The wallet MUST refuse a file whose name, version or `check` is wrong. It looks
at them in this order, because a later version may compute `check` in another
way. It MUST also refuse a file where `m` is 0, where a position is 20 or more
or does not follow the one before it in increasing order, or that is too short
for its locks and the 16 bytes of the tag.

For each position `p_j` in the file, it computes its own approval and tries to
decrypt with

    key = lock_j XOR BLAKE2b-256("ZcashZIP48BkLck1", head || approval_pj)

If nothing decrypts, the backup is not for this seed, or this copy was altered
on purpose: another one may open. If something does, the wallet MUST check that
the hash of the policy is `digest`, and refuse the file otherwise: a cosigner who
knows `key` can write anything under it.

The policy is then authenticated, and every key in it with it. The checks of
ZIP 48 for restoring a policy still apply, with `p_j` as the position of this
wallet: the origin there MUST carry the fingerprint of its seed. This format does
not look at the policy itself. So the wallet is the one that refuses a threshold
above the number of cosigners, or a key that appears twice.

The other positions prove nothing. They are what the maker of the file wrote,
and this wallet cannot try their locks. It MUST NOT show them as approvals of
the others, and one that is not in the policy is no reason to refuse the file.

If the seed stays inside a signer, the signer opens the file itself. It MUST NOT
give out an approval for a policy that it only knows from a file.

| Situation | Result |
|---|---|
| A cosigner cannot be reached | The file opens all the same. ZIP 48 still recommends comparing the commitment with the others before giving out the address again or using it for change. |
| A key, the threshold or the order was changed | The file is refused. |
| The copy is damaged | `check` tells it, unless someone altered the copy on purpose: then nothing decrypts. Another copy will do. |
| The file is older than the last export | It opens. The wallet restores the addresses it covers and tells the user that coverage of others is unknown. |
| Two files open, with different policies | The user accepted both. The wallet watches both, and gives out no address before the user has confirmed with the other cosigners which one is in use. If both have the same policy identifier and give different keys for one position and child, the rule of ZIP 48 on conflicts applies. |
| The group was replaced since, or its setup was abandoned after this user had approved | It opens. An approval shows that this user accepted, not that the group was ever used. Only the other cosigners can tell. |
| No file opens | No file authenticates the policy. It MUST NOT be used to receive until the cosigners have authenticated it again, as at setup. |

In the last case the coins are not always lost. The commitment in the address
proves the threshold and the keys, wherever they come from. After a first
spend the chain itself holds them, and enough cosigners can move the coins out
with their seeds and the address.

## Between the setup and the loss

A backup may wait for years, and nobody notices a lost seed until a spend needs
it. From time to time, each cosigner SHOULD open their own copy with their own
seed, in the wallet or the signer that already holds it, and tell the others.

A copy that opens shows that it is intact, that this seed is the right one, and
that its owner accepted this policy. It does not show that the others still have
their seeds, or that they can be reached. That is why each of them has to do it.
If one cannot any more, the group moves its coins to new keys while enough
cosigners are left.

## Security

An approval is a hash of a secret key, of `digest` and of the position. Without
the seed, the approval for a policy that was never accepted cannot be computed.
Nobody can then make a lock that this wallet would undo, so nothing decrypts.
Under a `digest` that was accepted, only the policy with that hash is taken.

With the seed, all of this can be made. A stolen seed cannot spend alone in a
2-of-3 group, but the thief can prepare a file for a group of their own and have
the owner restore from it. The comparison that ZIP 48 recommends after a
restoration is what shows it: the user SHOULD compare the commitment with at
least one other cosigner before the wallet gives out the address again.

Another cosigner can also break things without forging any: a false approval, or
a lock changed in the copy they keep. Step 4 of the setup shows the first, and
another copy makes up for the second.

A restoration does not reset the number of signatures that a key may still make.
Bonsai keeps no state, so a key restored from its seed signs safely on any number
of devices. But [ZIP 274] allows 2^21 signatures with a regular key and 2^28 with
a high-volume one, counted across all its copies. This file does not hold the
count, and ZIP 48 does not say yet how a restored wallet keeps it ([zips#1595]).
An ordinary group stays far below: a regular key can spend a hundred coins a day
for 57 years. If the address may have been paid in every block, the cosigners
SHOULD move to new keys after a restoration.

Everything here is a hash or a symmetric cipher with 256-bit keys. There is no
public-key cryptography for a quantum computer to break.

Someone who already has the whole policy can recognize its backup by `digest`.
Anyone can tell that two files come from the same policy: both show the same
`digest`.

## Why not BIP 138

[BIP 138] is Bitcoin's draft for the same loss, also with one file that each
cosigner opens alone. It cannot be used here. Its encryption key comes from the
extended public keys of the cosigners, and it leaves out literal public keys,
because spending reveals them. Bonsai has no public derivation, so a ZIP 48
policy holds literal keys only, and BIP 138 has a wallet refuse to make a
backup when no other key is left.

Starting from the seed also gives what public keys cannot: the policy that
opens is one that this cosigner accepted. With BIP 138, whoever knows the
extended public keys can write a file that opens.

## Test vectors

[`vectors/v1.json`](vectors/v1.json) has:

- the backups of a 2-of-3 group on each network and of an 11-of-20 group, with
  the digest and every approval of each, and the approval keys of the first
  three cosigners;
- files that open although something in them is unusual;
- files and approvals to refuse, with the reason. The names of the reasons are
  those of the Rust crate: another reader can have its own;
- files that open, but whose policy the wallet has to refuse.

[BIP 138]: https://github.com/bitcoin/bips/blob/master/bip-0138.md
[ZIP 48]: https://zips.z.cash/zip-0048
[ZIP 274]: https://zips.z.cash/zip-0274
[zips#1590]: https://github.com/zcash/zips/pull/1590
[zips#1595]: https://github.com/zcash/zips/issues/1595
[zips#1596]: https://github.com/zcash/zips/issues/1596
[zips#1601]: https://github.com/zcash/zips/issues/1601
