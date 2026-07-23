// Self-contained test runner for SFETool. No external test framework: a small
// CHECK macro tracks pass/fail and the process exit code reflects the result,
// so it works as a CI gate (`make test`).
//
// Auth flows (register/login) are exercised by the end-to-end manual run in the
// README; these automated tests focus on the pure logic and the file-crypto
// pipeline, and only touch temporary `tmp_*` files.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>

#include "validation_utils.h"
#include "utils.h"
#include "sfetool.h"

static int g_run = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                        \
    do {                                                        \
        g_run++;                                                \
        if (cond) {                                             \
            printf("  \x1b[0;32m[PASS]\x1b[0m %s\n", msg);      \
        } else {                                                \
            g_failed++;                                         \
            printf("  \x1b[0;31m[FAIL]\x1b[0m %s\n", msg);      \
        }                                                       \
    } while (0)

static void section(const char *title) {
    printf("\n\x1b[1;34m== %s ==\x1b[0m\n", title);
}

static int writeFile(const char *path, const char *data, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    fwrite(data, 1, n, f);
    fclose(f);
    return 0;
}

static long readFile(const char *path, unsigned char *buf, size_t max) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    long n = (long)fread(buf, 1, max, f);
    fclose(f);
    return n;
}

static int fileExists(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f) { fclose(f); return 1; }
    return 0;
}

// Portable substring search over raw bytes (no memmem on all platforms).
static int contains(const unsigned char *hay, long hayLen, const char *needle) {
    long n = (long)strlen(needle);
    for (long i = 0; i + n <= hayLen; i++) {
        if (memcmp(hay + i, needle, (size_t)n) == 0) return 1;
    }
    return 0;
}

static void test_validation(void) {
    section("Input validation");
    int min3 = 3;
    CHECK(minLength("abcd", &min3) == VALID, "minLength accepts long enough");
    CHECK(minLength("ab", &min3) == TOO_SHORT, "minLength rejects too short");

    CHECK(isEmail("alice@example.com", NULL) == VALID, "email: valid address");
    CHECK(isEmail("alice@example", NULL) == EMAIL_FORMAT_INVALID, "email: rejects missing TLD");
    CHECK(isEmail("alice@@x.com", NULL) == EMAIL_FORMAT_INVALID, "email: rejects double @");
    CHECK(isEmail("@x.com", NULL) == EMAIL_FORMAT_INVALID, "email: rejects empty local part");
    CHECK(isEmail("a b@x.com", NULL) == EMAIL_FORMAT_INVALID, "email: rejects whitespace");

    CHECK(isPassword("Passw0rd!", NULL) == VALID, "password: strong password valid");
    CHECK(isPassword("passw0rd!", NULL) == MISSING_UPPERCASE, "password: needs uppercase");
    CHECK(isPassword("Password!", NULL) == MISSING_DIGIT, "password: needs a digit");
    CHECK(isPassword("Passw0rd", NULL) == MISSING_SPECIAL, "password: needs a special char");

    CHECK(isAlphaNumeric("abc123", NULL) == VALID, "alnum: accepts letters+digits");
    CHECK(isAlphaNumeric("abc 1", NULL) == NON_ALPHANUMERIC_FOUND, "alnum: rejects space");
}

static void test_hash_and_hex(void) {
    section("Hashing and hex encoding");
    unsigned char bytes[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    char hex[9];
    byteToHex(bytes, 4, hex);
    CHECK(strcmp(hex, "deadbeef") == 0, "byteToHex encodes correctly");

    unsigned char *back = NULL;
    size_t backLen = 0;
    hexToBytes("deadbeef", &back, &backLen);
    CHECK(backLen == 4 && back && memcmp(back, bytes, 4) == 0, "hexToBytes round-trips");
    free(back);

    unsigned char h1[EVP_MAX_MD_SIZE], h2[EVP_MAX_MD_SIZE], h3[EVP_MAX_MD_SIZE];
    int l1 = hashPassword((unsigned char *)"secret", h1);
    int l2 = hashPassword((unsigned char *)"secret", h2);
    int l3 = hashPassword((unsigned char *)"secreu", h3);
    CHECK(l1 == 32, "SHA-256 hash is 32 bytes");
    CHECK(l1 == l2 && memcmp(h1, h2, 32) == 0, "hash is deterministic");
    CHECK(l3 == 32 && memcmp(h1, h3, 32) != 0, "hash differs for different input");
}

static void test_encrypt_decrypt(void) {
    section("Encrypt / decrypt round-trip");
    makeDir("data"); // encryptFile writes an audit log under data/
    const char *plain = "The quick brown fox jumps over the lazy dog.\n0123456789\n";
    const char *password = "Secret123!";

    writeFile("tmp_a.txt", plain, strlen(plain));
    CHECK(encryptFile("tmp_a.txt", password) == ENCRYPTFILE_SUCCESS, "encryptFile succeeds");
    CHECK(fileExists("tmp_a.txt.enc"), "produces a .enc file");

    unsigned char enc[1024];
    long encN = readFile("tmp_a.txt.enc", enc, sizeof(enc));
    CHECK(encN >= SFE_SALT_LEN + SFE_IV_LEN, "ciphertext includes salt+IV header");
    CHECK(!contains(enc, encN, "quick brown"), "plaintext is absent from ciphertext");

    // A second file with identical content must get a different salt+IV header.
    writeFile("tmp_b.txt", plain, strlen(plain));
    encryptFile("tmp_b.txt", password);
    unsigned char enc2[1024];
    long enc2N = readFile("tmp_b.txt.enc", enc2, sizeof(enc2));
    CHECK(enc2N >= 32 && memcmp(enc, enc2, 32) != 0, "random salt+IV per file (headers differ)");

    remove("tmp_a.txt");
    CHECK(decryptFile("tmp_a.txt.enc", password) == DECRYPTFILE_SUCCESS, "decryptFile succeeds");
    unsigned char dec[1024];
    long decN = readFile("tmp_a.txt", dec, sizeof(dec));
    CHECK(decN == (long)strlen(plain) && memcmp(dec, plain, (size_t)decN) == 0,
          "recovered file is byte-identical to the original");
}

static void test_wrong_password_safety(void) {
    section("Wrong-password safety");
    const char *plain = "sensitive data here\n";
    writeFile("tmp_c.txt", plain, strlen(plain));
    encryptFile("tmp_c.txt", "Secret123!");
    remove("tmp_c.txt");

    CHECK(decryptFile("tmp_c.txt.enc", "WrongPass9!") == DECRYPTFILE_DECRYPTION_ERROR,
          "wrong password is rejected");
    CHECK(!fileExists("tmp_c.txt"), "no partial plaintext is left behind");

    CHECK(decryptFile("not_encrypted.txt", "x") == DECRYPTFILE_BAD_FORMAT,
          "a non-.enc filename is rejected");
}

static void test_integrity_store(void) {
    section("Integrity hashing and CSV store");
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hashLen = 0;
    CHECK(computeFileHash("tmp_a.txt", hash, &hashLen) == 0 && hashLen == 32,
          "computeFileHash returns a SHA-256 digest");

    char hex[EVP_MAX_MD_SIZE * 2 + 1];
    byteToHex(hash, (int)hashLen, hex);

    remove("tmp_integrity.csv");
    CHECK(appendToCsv("tmp_integrity.csv", "fileA", hex) == CSV_SUCCESS, "appendToCsv writes a record");

    char got[EVP_MAX_MD_SIZE * 2 + 1];
    CHECK(readFromCsv("tmp_integrity.csv", "fileA", got, sizeof(got)) == CSV_SUCCESS &&
          strcmp(got, hex) == 0, "readFromCsv returns the stored hash");
    CHECK(readFromCsv("tmp_integrity.csv", "missing", got, sizeof(got)) == FILENAME_NOT_FOUND,
          "readFromCsv reports missing filenames");
}

static void cleanup(void) {
    remove("tmp_a.txt");   remove("tmp_a.txt.enc");
    remove("tmp_b.txt");   remove("tmp_b.txt.enc");
    remove("tmp_c.txt");   remove("tmp_c.txt.enc");
    remove("tmp_integrity.csv");
}

int main(void) {
    printf("\x1b[1mSFETool test suite\x1b[0m\n");

    test_validation();
    test_hash_and_hex();
    test_encrypt_decrypt();
    test_wrong_password_safety();
    test_integrity_store();
    cleanup();

    printf("\n----------------------------------------\n");
    if (g_failed == 0)
        printf("\x1b[0;32mAll %d checks passed.\x1b[0m\n", g_run);
    else
        printf("\x1b[0;31m%d of %d checks FAILED.\x1b[0m\n", g_failed, g_run);

    return g_failed == 0 ? 0 : 1;
}
