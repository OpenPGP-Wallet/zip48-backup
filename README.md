# zip48-backup

A backup file for the policy of a Zcash post-quantum multisig group
([ZIP 48](https://zips.z.cash/zip-0048), Revision 1).

**Draft.** The format can still change, no wallet uses it yet, and nobody has
reviewed it. Do not use it for real funds.

It was [tried on Testnet](https://github.com/zcash/zips/issues/1596#issuecomment-8076598432):
a test wallet restored a 2-of-3 group from its seed and another cosigner's copy,
then spent with that cosigner. The same was done on Mainnet with a small amount on
31 December 2026, in
`e7dd79be5a2c3a4740047cdb2a7349e58e33f1955ce91fdf2e1e6b77f0da0ad6`. Questions and
objections are welcome as an issue here.

## Why

In a 2-of-3 group, two seeds are not enough to spend. A spend has to show all
three public keys, and no cosigner can derive the keys of the others. Before a
first spend, the chain does not have them either. So everyone has to keep the
policy of the group, its threshold and every public key, next to their seed. And
a wallet restored from its seed has to know that this policy is the right one,
even when a cosigner cannot be reached.

ZIP 48 asks for that backup and leaves its form open
([zips#1596](https://github.com/zcash/zips/issues/1596)). This is one answer:

- each cosigner whose approval is in the file opens it with their seed alone,
  whoever kept the copy;
- it only gives a policy that this cosigner accepted: with another threshold,
  key or order, nothing opens;
- whoever finds it learns the network, the size of the group and the positions
  that the file lists, but not its keys or its address.

A 2-of-3 group with one address takes about 430 bytes (429 on Testnet, 432 on
Mainnet).

## What is here

- [`FORMAT.md`](FORMAT.md): the format, for another implementation.
- `src/lib.rs`: the Rust crate. `no_std`, no unsafe code, and no Zcash library:
  it takes and gives the bytes of a `Z48P` export.
- [`vectors/v1.json`](vectors/v1.json): the reference files, unusual ones that
  open all the same, files and approvals to refuse, with the reason, and files
  that open but whose policy the wallet has to refuse.
- [`reader/read_backup.py`](reader/read_backup.py): a second reader by the same
  author, written from `FORMAT.md` with nothing but Python. One by someone else
  is still missing.

```console
$ cargo test
$ python3 reader/read_backup.py --check vectors/v1.json
```

## License

MIT. Written by Khadim, who also maintains
[frost-zec](https://github.com/OpenPGP-Wallet/frost-zec) and
[OpenPGP Wallet](https://github.com/OpenPGP-Wallet/openpgp-wallet).
