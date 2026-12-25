# Contributing to zip48-backup

A wrong byte here can lock someone out of their coins years later, so changes
are reviewed with that in mind.

## Before you start

- The format is still a draft. Questions and objections about it are welcome,
  as an issue here or on [zips#1596](https://github.com/zcash/zips/issues/1596).
- For anything larger than a small fix, open an issue first so we can agree on
  the approach.
- Security problems: please do not open a public issue. Use GitHub's private
  vulnerability reporting on this repository instead.

## Code style

The project follows the
[librustzcash style guides](https://github.com/zcash/librustzcash/blob/main/CONTRIBUTING.md#styleguides).
In practice:

- Code is formatted with `cargo fmt`, and
  `cargo clippy --all-targets -- -D warnings` must pass.
- The crate stays `no_std`, without unsafe code. A new dependency needs a good
  reason.
- What comes from a file or from another cosigner gives an error, never a
  panic.
- Comments explain why, not what. Cite the ZIP or the section a rule comes from.
- Never log or print a seed, a SLIP-21 key or the value of an approval.

## Tests

```console
$ cargo test
$ python3 reader/read_backup.py --check vectors/v1.json
```

- The crate and the Python reader must make the same files and refuse the same
  ones. A change of the format changes `FORMAT.md`, both of them and the vectors
  together.
- A new check comes with a file that it refuses.
- Once version 1 is final, its vectors do not change any more. Another format
  takes another version number.

## Commits and pull requests

- Keep commits focused, one logical change each, with a message that says what
  changed and why.
- Rebase on `main` rather than merging it into your branch.
- A pull request should pass CI before review.

By contributing, you agree that your contributions are licensed under the MIT
license of this repository.
