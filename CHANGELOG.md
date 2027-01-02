# Changelog
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), except that
an increase to the minimum supported Rust version is not treated as a breaking change.

## [0.1.0-rc.1] - 2027-01-02

### Changed
- The crate is named `certval-pkcs12` (library `certval_pkcs12`), where it was `pkcs12_builder`.
  A consumer can keep its `pkcs12_builder::` paths by naming the package in its manifest:
  `pkcs12_builder = { package = "certval-pkcs12", version = "…" }`.
- `cms` and `pkcs12` are taken from crates.io, at `=0.3.0-rc.2` and `=0.2.0-rc.0`, where they were
  patched in from the RustCrypto formats repository.
- `MAX_ITERATION_COUNT` is 10,000,000, where it was 100,000,000.
- PBES2 with a key derivation function other than PBKDF2 is refused when parsing. The cost of scrypt
  was not limited.
- The main certificate is the one whose `localKeyID` matches the key's, where there is one.
- A certificate bag that does not hold an X.509 certificate is an error.

### Added
- `Error::MacVerificationFailed` and `Error::DecryptionFailed`.
- License files and the manifest fields publication needs. The crate is licensed Apache-2.0 OR MIT.
