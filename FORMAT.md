# Policy backup for ZIP 48 post-quantum groups

Draft, version 1. The names of the records, the label and the personalizations
are proposals.

This text answers two points that [ZIP 48] Revision 1 leaves to wallets: the
container of a policy backup, and how a restored wallet authenticates it
([zips#1596]). "MUST", "SHOULD" and "MAY" are to be read as in BCP 14.
"Wallet" stands for whatever holds the seed, hardware signers included.

## What the file does

- A cosigner whose approval is in the file opens it with its seed alone. Any
  copy will do, whoever kept it, and no other cosigner takes part.
- What comes out is a policy that the user of that seed accepted at setup.
  Nobody can make a file that shows another threshold, key or order, not even
  another cosigner.
- Anyone else learns the size of the group and which positions can open the
  file, but not the keys, the fingerprints or the address.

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

`digest` covers the threshold and each key with its owner and its position.
Neither value of ZIP 48 does that alone: the policy identifier leaves out the
keys, and the commitment sorts them.

## Setup

1. Each wallet runs the checks of ZIP 48 on the policy, and its user compares
   it with the other cosigners. Comparing the 32 bytes of `digest` covers what
   the policy identifier and the commitments cover.
2. Only then does the wallet give `approval_i` to the others, in this record
   of 77 bytes:

        "Z48A" 01 00 00 00 || digest || i || approval_i || check

   `check` is the first 4 bytes of `BLAKE2b-256("ZcashZIP48BkChk1", x)`, where
   `x` is all that comes before it.
3. Each wallet makes the file from the approvals it received and its own,
   opens it with its seed, decodes the policy that comes out, and has the user
   store it. The address comes after.

An approval with a wrong name, version, length or `check` MUST be refused. So
MUST one for a position that is not in the policy, one with another `digest`,
and two different ones for the same position. Another `digest` means that the
cosigners do not agree on the policy, or that their exports do not hold the same
keys.

Decoding matters because this format carries the bytes of the policy as they
are. `Z48P` gained its `start` field on 22 December 2026 ([zips#1590]) and kept
version 1: a file made from the earlier encoding opens, but a decoder that
follows the current ZIP 48 refuses the policy inside.

A wallet can only try its own approval. Cosigners SHOULD therefore check once
that their files are the same, by the SHA-256 of the file or by sending it: then
every copy opens for everyone.

An approval never expires. A wallet MUST NOT give one before its user accepted
the policy: a policy that was refused could come back one day as the backup of
the real one. Approvals open the file, so they SHOULD travel on a private
channel. Someone who intercepts them can read the policy, not change it.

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

The nonce can be constant: `key` depends on `digest`, so it never encrypts two
policies. The same approvals always give the same file. A 2-of-3 group with
one address takes 429 bytes on Testnet and 432 on Mainnet, whose coin type is
one byte longer in each origin.

With the approval of every cosigner, all of them have the same file and any
copy serves everyone. If the wallet of a cosigner does not know this format,
the others make the file without it. A single approval is enough, and then the
file serves that cosigner only.

A file holds one export. New keys at other children make another export, so
other approvals and another file. The first file stays good for its children.

## Restoration

The wallet MUST refuse a file whose name, version or `check` is wrong. It MUST
also refuse one where `m` is 0, where a position is 20 or more or does not
follow the one before it in increasing order, or that is too short for its
locks and the 16 bytes of the tag.

For each position `p_j` in the file, it computes its own approval and tries to
decrypt with

    key = lock_j XOR BLAKE2b-256("ZcashZIP48BkLck1", head || approval_pj)

If nothing decrypts, the backup is not for this seed. If something does, the
wallet MUST check that the hash of the policy is `digest`, and refuse the file
otherwise: a cosigner who knows `key` can write anything under it.

The policy is then authenticated, and every key in it with it. The checks of
ZIP 48 for restoring a policy still apply. If the seed stays inside a signer,
the signer opens the file itself. It MUST NOT give out an approval for a policy
that it only knows from a file.

| Situation | Result |
|---|---|
| A cosigner cannot be reached | The file opens all the same. ZIP 48 still recommends comparing the commitment with the others before giving out the address again or using it for change. |
| A key, the threshold or the order was changed | The file is refused. |
| The copy is damaged | `check` tells it. Another copy will do. |
| The file is older than the last export | It opens. The wallet restores the addresses it covers and tells the user that coverage of others is unknown. |
| Two files open, with different policies | The user accepted both. The wallet watches both. If both have the same policy identifier and give different keys for one position and child, the rule of ZIP 48 on conflicts applies. |
| The group was replaced since | It opens. Only the other cosigners can tell. |
| No file opens | No file authenticates the policy. It MUST NOT be used to receive until the cosigners have authenticated it again, as at setup. |

In the last case the coins are not always lost. The commitment in the address
proves the threshold and the keys, wherever they come from. After a first
spend the chain itself holds them, and enough cosigners can move the coins out
with their seeds and the address.

## Security

An approval is a hash of a secret key, of `digest` and of the position. Without
the seed, the approval for a policy that was never accepted cannot be computed.
Nobody can then make a lock that this wallet would undo, so nothing decrypts.
Under a `digest` that was accepted, only the policy with that hash is taken.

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

[`vectors/v1.json`](vectors/v1.json) has the backups of a 2-of-3 group and of an
11-of-20 group, with the digest and every approval of each, the approval keys of
the first three cosigners, and 19 files to refuse.

[BIP 138]: https://github.com/bitcoin/bips/blob/master/bip-0138.md
[ZIP 48]: https://zips.z.cash/zip-0048
[zips#1590]: https://github.com/zcash/zips/pull/1590
[zips#1596]: https://github.com/zcash/zips/issues/1596
[zips#1601]: https://github.com/zcash/zips/issues/1601
