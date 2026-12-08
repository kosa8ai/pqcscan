# pqcscan

Find the cryptography a quantum computer breaks, and the post-quantum crypto you already use, in a codebase.

`pqcscan` reads source code, TLS and SSH configs, PEM keys and certificates, and dependency manifests. It lists every place that uses RSA, ECDSA, ECDH, EdDSA/Ed25519, X25519, Diffie-Hellman or DSA, and every place that uses ML-KEM, ML-DSA, SLH-DSA or a hybrid such as `X25519MLKEM768`. Each finding gives the file, line, algorithm, why it matters and what to move to.

It is one Python package with no dependencies, runs offline, and never prints key material.

```
$ pqcscan .
SEV     LOCATION        ALGORITHM           CATEGORY    WHY
medium  ecdsa.go:111    ECDSA               vulnerable  Classical signature: Shor's algorithm lets an attacker forge signatures.
medium  ed25519.go:20   JWT RS/PS/ES/EdDSA  vulnerable  JWT signed with a classical algorithm. (+3 more)
medium  rsa.go:88       RSA                 vulnerable  Classical signature: Shor's algorithm lets an attacker forge signatures.
medium  rsa_pss.go:127  RSA                 vulnerable  Classical signature: Shor's algorithm lets an attacker forge signatures.
info    mldsa.go:36     ML-DSA              pq          ML-DSA (FIPS 204) post-quantum signature. (+5 more)

36 files scanned. 4 quantum-vulnerable (4 medium), 1 post-quantum or hybrid, 0 to review.

What to do:
  - Plan a move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), or a hybrid/composite signature, ...
  - JOSE has no finished post-quantum algorithm yet (ML-DSA for JOSE/COSE is an IETF draft). ...
```

(That is `golang-jwt/jwt` with `--skip-tests`.)

## Install

```sh
pipx install kosa8-pqcscan      # or: pip install kosa8-pqcscan
uvx --from kosa8-pqcscan pqcscan .   # run once without installing
```

Python 3.9 or newer. No other dependencies.

## Use

```sh
pqcscan                         # scan the current directory
pqcscan src/ deploy/            # scan some paths
pqcscan --skip-tests            # leave out tests, fixtures and testdata
pqcscan --json > pqc.json       # machine-readable
pqcscan --sarif pqc.sarif       # SARIF 2.1.0 for code scanning
pqcscan --fail-on high          # exit 1 if a high-severity quantum-vulnerable finding exists
pqcscan --fail-on vulnerable    # exit 1 on any quantum-vulnerable finding
pqcscan --quiet                 # table only, no summary or next steps
pqcscan --no-pq                 # only the quantum-vulnerable findings
pqcscan --exclude 'docs/*'      # skip paths (repeatable)
```

`--fail-on` decides the exit code for CI:

| Value | Exit 1 when |
|---|---|
| `any` | any quantum-vulnerable finding, or a crypto library to review |
| `vulnerable` | any quantum-vulnerable finding |
| `high`, `medium`, `low`, `info` | a quantum-vulnerable finding at that severity or above |
| `none` (or `never`, the default) | never |

Post-quantum and hybrid findings are inventory and never fail a build.

On a terminal, the table is followed by a short summary: quantum-vulnerable findings by algorithm, how many files they are in, and whether ML-KEM or ML-DSA is already used, plus two next steps (a signed report from `kosa8 cloud pqc scan owner/repo` on [kosa8 Cloud](https://kosa8.com/cloud), or a [post-quantum readiness review](https://kosa8.com/post-quantum-migration)). It is left out with `--quiet`, when output is piped or redirected, and always with `--json` and `--sarif -`.

When `GITHUB_STEP_SUMMARY` is set (inside GitHub Actions), pqcscan also appends a Markdown summary to the job's summary page: totals, a table by algorithm, the quantum-vulnerable findings and the `--fail-on` result. `--no-step-summary` turns that off.

## GitHub Action

```yaml
name: pqcscan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # only for upload-sarif
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kosa8ai/pqcscan@v1
        with:
          fail-on: vulnerable  # any | vulnerable | high | medium | low | info | none
          upload-sarif: true   # show findings in the Security tab
```

Inputs: `path` (default `.`), `fail-on` (default `none`), `skip-tests` (default `true`), `args` (extra flags), `sarif-file` (default `pqcscan.sarif`), `upload-sarif` (default `false`), `step-summary` (default `true`: write a findings summary to the job page). Outputs: `sarif-file`, `exit-code`. The action installs pqcscan from its own checkout, so it does not download anything from PyPI.

## What it finds

| Where | Quantum-vulnerable | Post-quantum / hybrid |
|---|---|---|
| Python | `cryptography` RSA/EC/DH/DSA/X25519/Ed25519, PyCryptodome, `rsa`, `ecdsa`, PyNaCl, paramiko keys | `oqs` ML-KEM / ML-DSA names |
| Go | `crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519`, `crypto/ecdh`, `x/crypto/curve25519`, `tls.CurveP256` etc. | `crypto/mlkem`, `tls.X25519MLKEM768` |
| JavaScript / TypeScript | `generateKeyPair('rsa'\|'ec'\|'ed25519'\|'x25519')`, `createECDH`, `publicEncrypt`, WebCrypto ECDH/ECDSA/RSA, node-forge, tweetnacl | ML-KEM / ML-DSA names |
| Java / Kotlin / Scala | `KeyPairGenerator`, `KeyAgreement`, `Signature`, `Cipher.getInstance("RSA…")` | ML-KEM / ML-DSA names |
| C# | `RSA.Create`, `ECDsa`, `ECDiffieHellman`, `DSA` | ML-KEM / ML-DSA (`MLKem`, `MLDsa`) |
| Rust | `rsa`, `p256`/`p384`/`k256`, `ed25519-dalek`, `x25519-dalek`, `ring` | `ml-kem`, `libcrux` names |
| C / C++ | OpenSSL `EVP_PKEY_RSA/EC/X25519/ED25519/DH`, `RSA_generate_key`, libsodium `crypto_box`/`crypto_sign` | `OQS_KEM_new`, `OQS_SIG_new` |
| Ruby, PHP, Swift | `OpenSSL::PKey`, `OPENSSL_KEYTYPE_*`, sodium, CryptoKit `P256`/`Curve25519` | |
| JWT (any language) | `RS*`, `PS*`, `ES*`, `EdDSA` algorithms | |
| TLS config | nginx/HAProxy/Apache/OpenSSL group lists without a hybrid | `X25519MLKEM768`, `SecP256r1MLKEM768` |
| SSH config | `KexAlgorithms` without `mlkem768x25519-sha256`/`sntrup761x25519-sha512`; `diffie-hellman-group*-sha1`; `ssh-rsa`, `ssh-dss` | `mlkem768x25519-sha256`, `sntrup761x25519-sha512` |
| Cloud KMS config | `RSA_*`, `ECC_NIST_*` key specs | |
| PEM files | certificates and public keys by algorithm OID and RSA size; committed private keys (header only) | ML-DSA, ML-KEM, SLH-DSA keys |
| Manifests | crypto libraries in `requirements.txt`, `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`, `pom.xml`, Gradle, `Gemfile`, `composer.json` | liboqs, `@noble/post-quantum`, CIRCL, `ml-kem`, Bouncy Castle PQC |

Pre-standard names (Kyber, Dilithium, SPHINCS+) are reported as `low` with a hint to move to the FIPS 203/204/205 names.

## How it classifies

Each finding has a **category**:

- `vulnerable`: broken by a large quantum computer running Shor's algorithm (RSA, DSA, DH, ECDH, ECDSA, EdDSA, X25519/X448).
- `hybrid`: classical and post-quantum together, for example `X25519MLKEM768`. The classical half of a hybrid in the same file is reported here, not as vulnerable.
- `pq`: post-quantum only (ML-KEM, ML-DSA, SLH-DSA).
- `unknown`: a crypto library dependency whose algorithms depend on how you call it.

And a **severity** for vulnerable findings:

- `high`: key exchange and encryption (ECDH, X25519, DH, RSA encryption, TLS/SSH groups), keys under 2048 bits, and committed private keys. Traffic recorded today can be decrypted once a quantum computer exists ("harvest now, decrypt later"), so these come first.
- `medium`: signatures (RSA, ECDSA, EdDSA, DSA, JWT). A forged signature needs a quantum computer at the time of the attack, so there is more time, but long-lived signatures (firmware, releases, root keys) still need planning.
- `low` / `info`: libraries to review, and the post-quantum inventory.

Symmetric crypto (AES, ChaCha20) and hashes (SHA-2, SHA-3) are not reported: Grover's algorithm only halves their effective strength, and AES-256 and SHA-256+ remain fine.

## Keeping the noise down

- Patterns name concrete APIs and config keys (`rsa.GenerateKey(`, `KeyAgreement.getInstance("ECDH")`, `ssl_ecdh_curve`), not bare words like "RSA", so prose and variable names don't match.
- One finding per rule per file, with a count of the other matching lines (`+3 more`). It points at the first line that isn't an import.
- Comment lines don't produce vulnerable findings.
- Manifests are read only inside their dependency sections, so a project's own name or author line doesn't match.
- Skipped: `.git`, `node_modules`, `vendor`, `third_party`, `dist`, `build`, `target`, virtualenvs and other hidden or generated directories; anything in the root `.gitignore`; binary files; minified files; files over 1 MiB (`--max-bytes`).
- `--skip-tests` leaves out `test/`, `tests/`, `__tests__/`, `spec/`, `testdata/`, `fixtures/` and `*_test.*`, `test_*`, `*.test.*`, `*.spec.*` files.

## Output formats

`--json` prints one JSON document and nothing else. `schema` names its shape: fields may be added within `kosa8.pqcscan.v1`, but none are renamed or removed.

```json
{
  "schema": "kosa8.pqcscan.v1",
  "tool": "pqcscan",
  "version": "0.2.0",
  "scans": [{
    "root": "/path/to/repo",
    "summary": {"files_scanned": 36, "findings": 5, "by_category": {"vulnerable": 4, "pq": 1}, "vulnerable_by_severity": {"medium": 4}},
    "findings": [{
      "rule_id": "go-rsa", "file": "rsa.go", "line": 88, "algorithm": "RSA",
      "category": "vulnerable", "severity": "medium",
      "why": "Classical signature: Shor's algorithm lets an attacker forge signatures.",
      "hint": "Plan a move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) ...",
      "snippet": "if sigBytes, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, m.Hash, hasher.Sum(nil)); err == nil {",
      "count": 1, "lines": [88]
    }]
  }]
}
```

`--sarif FILE` writes SARIF 2.1.0: `high` → `error`, `medium` → `warning`, `low`/`info` → `note`. GitHub code scanning, GitLab, and most SARIF viewers read it.

## Limitations

pqcscan is a static, pattern-based scanner. It gives you an inventory to start from, not a proof.

- It sees names, not data flow. A key type chosen at runtime, read from config, or hidden behind your own wrapper won't be found. A library that calls RSA inside won't show up in your code, only as a dependency.
- It can't tell whether an X25519 call is part of a hybrid when the post-quantum half lives in another file.
- It doesn't check live servers. To see what a TLS endpoint negotiates, use `openssl s_client -groups X25519MLKEM768` or a TLS probe.
- Languages and libraries not in the table above are not covered. Contributions with a fixture and a test are welcome.

## Development

```sh
python3 -m unittest discover -s tests -v
python3 -m build             # sdist + wheel in dist/
```

Rules live in [`src/pqcscan/rules.py`](src/pqcscan/rules.py): one regular expression per rule, with the languages it applies to, a category, a severity, why it matters and a migration hint. Add a fixture under `tests/fixtures/` and an assertion in `tests/test_scanner.py` for every new rule.

## License

Apache-2.0. See [LICENSE](LICENSE).

---

Made by [kosa8](https://kosa8.com), post-quantum cybersecurity infrastructure for AI agents. To plan the migration step by step, read the [post-quantum migration guide](https://docs.kosa8.com/guides/post-quantum-migration/).
