# Security Policy

> **Note (`libbkcurves` / `bk/`):** This repository is a research fork of
> `bitcoin-core/secp256k1` adding experimental, unaudited `bk383` and `bk511`
> implementations under `bk/`. **Do NOT send security reports for `bk/` code to
> `secp256k1-security@bitcoincore.org`.** Report `bk/` issues through the
> `rbitcoin-org/libbkcurves` repository (e.g., GitHub Security Advisories or
> issues).

## Reporting a Vulnerability in Upstream `libsecp256k1`

To report security issues affecting unmodified upstream `libsecp256k1` code
outside `bk/`, send an email to secp256k1-security@bitcoincore.org (not for
support).

The following keys may be used to communicate sensitive information to developers:

| Name                 | Fingerprint                                        |
|----------------------|----------------------------------------------------|
| Pieter Wuille        | 133E AC17 9436 F14A 5CF1  B794 860F EB80 4E66 9320 |
| Tim Ruffing          | 09E0 3F87 1092 E40E 106E  902B 33BC 86AB 80FF 5516 |
| Sebastian Falbesoner | 6A8F 9C26 6528 E25A EB1D  7731 C237 1D91 CB71 6EA7 |

You can import a key by running the following command with that individual’s fingerprint: `gpg --keyserver hkps://keys.openpgp.org --recv-keys "<fingerprint>"` Ensure that you put quotes around fingerprints containing spaces.
