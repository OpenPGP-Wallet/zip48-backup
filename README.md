# zip48-backup

A backup file for the policy of a Zcash post-quantum multisig group
([ZIP 48](https://zips.z.cash/zip-0048), Revision 1).

**Draft.** The format can still change, and nobody has reviewed it yet. Do not
use it for real funds.

## Why

In a 2-of-3 group, two seeds are not enough to spend. Every spend shows the
three public keys, and no cosigner can derive the keys of the others. Everyone
has to keep the policy of the group next to their seed, and a wallet restored
from its seed has to know that this policy is the right one, even when a
cosigner cannot be reached.

ZIP 48 asks for that backup and leaves its form open
([zips#1596](https://github.com/zcash/zips/issues/1596)). This is one answer:

- each cosigner opens the file with their seed alone, whoever kept the copy;
- it only gives a policy that this cosigner accepted: with another threshold,
  key or order, nothing opens;
- whoever finds it learns the size of the group and who can open the file, by
  position, but not its keys or its address.

A 2-of-3 group with one address takes about 430 bytes (429 on Testnet, 432 on
Mainnet).

## What is here

- [`FORMAT.md`](FORMAT.md): the format, for another implementation.
- `src/lib.rs`: the Rust crate. `no_std`, no unsafe code, and no Zcash library:
  it takes and gives the bytes of a `Z48P` export.
- [`vectors/v1.json`](vectors/v1.json): the reference files, and 19 files that
  a reader must refuse, with the reason.
- [`reader/read_backup.py`](reader/read_backup.py): a second implementation,
  written from `FORMAT.md` with nothing but Python.

```console
$ cargo test
$ python3 reader/read_backup.py --check vectors/v1.json
```

## License

MIT
