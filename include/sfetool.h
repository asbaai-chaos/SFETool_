#include <stdint.h> // For consistent data types
#include "auth.h"
#ifndef SFETOOL_H
#define SFETOOL_H


#define USERS_FILE "data/users.dat"
#define SESSION_FILE "data/session.dat"
#define ENCRYPTION_LOG_FILE "data/encryption.log"
#define INTEGRITY_FILE "data/integrity.csv"
#define USER_INFO_MAX 300

// Cryptographic parameters (AES-128-CBC + PBKDF2-HMAC-SHA256)
#define SFE_KEY_LEN 16          // AES-128 key
#define SFE_IV_LEN 16           // AES block size
#define SFE_SALT_LEN 16         // per-file PBKDF2 salt
#define SFE_PBKDF2_ITERS 200000 // PBKDF2 iterations

#define SESSION_TIMEOUT_SECONDS (30 * 60) // 30 minutes

// Error Codes for Loading Users
typedef enum {
    LOAD_USERS_SUCCESS = 0,
    LOAD_USERS_FILE_OPEN_ERROR = -1,
    LOAD_USERS_MEMORY_ALLOCATION_ERROR = -2,
    LOAD_USERS_DATA_FORMAT_ERROR = -3,
} LoadUsersError;

// Error Codes for Saving Users
typedef enum {
    SAVE_USERS_SUCCESS = 0,
    SAVE_USERS_FILE_OPEN_ERROR = -1,
    SAVE_USERS_UNABLE_TO_WRITE = -2
} SaveUserError;

// Error Codes for Encrypting Files
typedef enum {
    ENCRYPTFILE_SUCCESS = 0,
    ENCRYPTFILE_FILE_ERROR = -100,           // General file access error
    ENCRYPTFILE_CONTEXT_ERROR = -101,        // Encryption context / key-derivation error
    ENCRYPTFILE_MEMORY_ERROR = -102,         // Memory allocation error
    ENCRYPTFILE_ENCRYPTION_ERROR = -103,     // Error during the encryption process
    ENCRYPTFILE_FILE_REPLACEMENT_ERROR = -104 // Unable to remove original file after encryption
} EncryptFileCode;

// Error Codes for Decrypting Files
typedef enum {
    DECRYPTFILE_SUCCESS = 0,
    DECRYPTFILE_FILE_ERROR = -200,           // General file access error
    DECRYPTFILE_CONTEXT_ERROR = -201,        // Decryption context / key-derivation error
    DECRYPTFILE_DECRYPTION_ERROR = -202,     // Wrong password or corrupted/tampered file
    DECRYPTFILE_BAD_FORMAT = -203            // File too small to contain a valid header
} DecryptFileCode;

// Session state codes
typedef enum {
    SESSION_ACTIVE = 0,
    SESSION_NONE = -1,        // No session file (not logged in)
    SESSION_READ_ERROR = -2,  // Session file unreadable / malformed
    SESSION_EXPIRED = -3,     // Session older than SESSION_TIMEOUT_SECONDS
    SESSION_WRITE_ERROR = -4  // Could not create the session
} SessionCode;

typedef enum {
    CSV_SUCCESS = 0,
    FILE_OPEN_ERROR,
    FILE_WRITE_ERROR,
    FILE_READ_ERROR,
    FILENAME_NOT_FOUND
} StatusCodeCSV;

/**
 * Loads user data from a file and populates an array of User structs.
 *
 * @param users       A pointer to a User* array to be allocated and populated.
 * @param usersSize   A pointer to a size_t variable where the number of users will be stored.
 *
 * @return            LOAD_USERS_SUCCESS (0) on success, or a negative error code.
 */
int loadUsers(User ***users, size_t *usersSize);

/**
 * Appends a single user to the users file.
 *
 * @param user        The User struct to save.
 * @return            SAVE_USERS_SUCCESS (0) if successful, or a negative error code.
 */
int saveUser(User *user);

/**
 * Encrypts a file using AES-128-CBC. The key is derived from the supplied
 * password with PBKDF2-HMAC-SHA256 and a random per-file salt. The output file
 * (original name + ".enc") begins with a header: [salt (16B)][IV (16B)],
 * followed by the ciphertext. Decryption therefore needs only the password.
 *
 * @param filename    The name of the file to be encrypted.
 * @param password    The password used to derive the encryption key.
 * @return            ENCRYPTFILE_SUCCESS (0) if successful, or a negative error code.
 */
int encryptFile(const char *filename, const char *password);

/**
 * Decrypts a ".enc" file produced by encryptFile(). Reads the salt+IV header,
 * re-derives the key from the password, and writes the recovered file without
 * the ".enc" extension. On a wrong password or tampered file the partial output
 * is removed so no corrupted plaintext is left behind.
 *
 * @param encryptedFileName   The name of the encrypted file (must end in ".enc").
 * @param password            The password used to derive the decryption key.
 * @return                    DECRYPTFILE_SUCCESS (0) if successful, or a negative error code.
 */
int decryptFile(const char *encryptedFileName, const char *password);

/**
 * Checks whether the given email already exists in USERS_FILE.
 * @return 1 if it exists, 0 if not, a negative number on error.
 */
int isEmailExists(const char *email);

/**
 * Fetches a heap-allocated copy of the user record for the given email.
 * @return A pointer to a User (caller frees), or NULL if not found / on error.
 */
User *getUserInfo(const char *email);

/**
 * Creates (or refreshes) the local session marker for the given email.
 * The marker is a plain "email|timestamp" file used only for local access
 * control; it holds no secret, so it is not encrypted.
 * @return SESSION_ACTIVE (0) on success, or a negative SessionCode.
 */
int createSession(const char *email);

/**
 * Reads the active session and returns whether it is still valid.
 * @return SESSION_ACTIVE (0) if a valid session exists, or a negative SessionCode.
 */
int checkActiveSession();

/**
 * Reads the active session and, if valid, copies its email into emailOut.
 * @return SESSION_ACTIVE (0) on success, or a negative SessionCode.
 */
int getActiveSessionEmail(char *emailOut, size_t size);

/** Computes the SHA-256 hash of a file. Returns 0 on success, negative on error. */
int computeFileHash(const char *filename, unsigned char *hash_out, unsigned int *hash_len);

/** Prints a hash as lowercase hex followed by a newline. */
void printHash(unsigned char *hash, unsigned int hash_length);

/** Appends a "filename,hash" record to the given CSV file. */
int appendToCsv(const char *csvFileName, const char *fileName, const char *hash);

/** Reads the hash stored for a given filename from the CSV file. */
int readFromCsv(const char *csvFileName, const char *fileName, char *hashBuffer, size_t bufferSize);

#endif
