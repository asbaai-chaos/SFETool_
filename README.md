# SFETool — Secure File Encryption Tool

A small command-line tool for encrypting and decrypting a single file with a
password. Written in C on top of OpenSSL's EVP API. Built as a learning project
to understand what actually happens between a password and a ciphertext.

## How it works

- **Password → key.** The encryption key is derived from your password with
  **PBKDF2-HMAC-SHA256** (200,000 iterations) and a random 16-byte salt that is
  unique to each file. The password is never stored.
- **Encryption.** Files are encrypted with **AES-128-CBC**. Each `.enc` file
  begins with a header — `[16-byte salt][16-byte IV]` — followed by the
  ciphertext, so decryption needs only the password (no environment variables,
  no key files).
- **Fails safely.** A wrong password or a tampered file is rejected at the
  PKCS#7 padding check, and any partial output is removed — the tool never
  leaves corrupted plaintext behind.
- **Integrity check.** The SHA-256 hash of the original file is recorded at
  encryption time (`data/integrity.csv`). After decryption the recovered file is
  re-hashed and compared, reporting `Integrity: OK` or `FAILED`.
- **Accounts.** Registration and login gate access to the tool. Account
  passwords are hashed with SHA-256 before storage; a local session marker
  (`data/session.dat`) keeps you logged in for 30 minutes.
- **Audit log.** Encrypt/decrypt/auth events are appended with timestamps to
  `data/*.log`.

> ⚠️ **Learning project, not a hardened product.** AES-128-CBC with a separate
> SHA-256 integrity file provides confidentiality and a tamper check, but not
> authenticated encryption. The natural next step is AES-GCM (or
> encrypt-then-MAC). SHA-256 is used for the account-password hash to keep the
> dependency surface small; a memory-hard hash (Argon2/bcrypt) would be the
> production choice.

## Build

The only dependency is **OpenSSL**. The tool is cross-platform C and builds on
Windows (MinGW/UCRT) and Linux.

### Windows (MSYS2 / UCRT64)

```bash
pacman -S mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-openssl make
make
```

### Linux (Debian/Ubuntu)

```bash
sudo apt install build-essential libssl-dev
make
```

The binary is produced at `bin/sfetool`.

## Tests

```bash
make test
```

Builds and runs the suite in `test/test_sfetool.c` (32 checks covering input
validation, hashing/hex encoding, the encrypt/decrypt round-trip, wrong-password
safety, and the integrity store). The process exits non-zero on any failure, so
it works as a CI gate.

## Usage

```text
sfetool --register <email>     Create an account (prompts for name + password)
sfetool --login <email>        Log in (prompts for password)
sfetool --encrypt <file>       Encrypt a file -> <file>.enc
sfetool --decrypt <file>.enc   Decrypt a .enc file and verify its integrity
sfetool --help                 Show help
```

Passwords must be at least 8 characters and include an uppercase letter, a
lowercase letter, a digit, and a special character.

### Example

```bash
$ ./bin/sfetool --register alice@example.com
$ ./bin/sfetool --login alice@example.com
$ echo "confidential notes" > secret.txt
$ ./bin/sfetool --encrypt secret.txt      # -> secret.txt.enc
$ rm secret.txt
$ ./bin/sfetool --decrypt secret.txt.enc  # -> secret.txt + "Integrity: OK"
```

## Project layout

```text
SFETool/
├── include/            Public headers
│   ├── auth.h          Accounts: register, login, verify, User struct
│   ├── sfetool.h       Encryption, sessions, integrity, storage
│   ├── utils.h         Hashing, hex, logging, echo control, mkdir
│   └── validation_utils.h  Rule-based input validation
├── src/                Implementation
├── makefile
└── README.md
```

## License

MIT — see [LICENSE](LICENSE).
