#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include "sfetool.h"
#include "utils.h"

// Derives a SFE_KEY_LEN key from a password and salt using PBKDF2-HMAC-SHA256.
static int deriveKey(const char *password, const unsigned char *salt, unsigned char *key) {
    if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password),
                          salt, SFE_SALT_LEN,
                          SFE_PBKDF2_ITERS, EVP_sha256(),
                          SFE_KEY_LEN, key) != 1) {
        return -1;
    }
    return 0;
}

// Load user data from file and populate the users array
int loadUsers(User ***users, size_t *usersSize) {
    char buffer[USER_INFO_MAX];
    *usersSize = 0; // Initialize usersSize

    FILE *pUsersFile = fopen(USERS_FILE, "r");
    if (pUsersFile == NULL) return LOAD_USERS_FILE_OPEN_ERROR;

    // Count lines to determine number of users
    size_t count = 0;
    while (fgets(buffer, USER_INFO_MAX, pUsersFile)) {
        count++;
    }
    fseek(pUsersFile, 0, SEEK_SET);

    if (count == 0) {
        fclose(pUsersFile);
        *users = NULL;
        return LOAD_USERS_SUCCESS;
    }

    User **temp = malloc(count * sizeof(User *)); // Allocate array of pointers
    if (temp == NULL) {
        fclose(pUsersFile);
        return LOAD_USERS_MEMORY_ALLOCATION_ERROR;
    }
    *users = temp;

    size_t index = 0;
    while (fgets(buffer, USER_INFO_MAX, pUsersFile)) {
        (*users)[index] = malloc(sizeof(User));
        if ((*users)[index] == NULL) {
            fclose(pUsersFile);
            cleanupUsers(*users, index);
            return LOAD_USERS_MEMORY_ALLOCATION_ERROR;
        }
        memset((*users)[index], 0, sizeof(User));

        char userId[USER_ID_MAX * 2 + 1] = {0};
        char name[USER_NAME_MAX] = {0};
        char email[USER_EMAIL_MAX] = {0};
        char password[USER_PASSWORD_MAX * 2 + 1] = {0};
        long createdAt = 0;
        long updatedAt = 0;

        int matched = sscanf(buffer, "%32[^|]|%49[^|]|%99[^|]|%64[^|]|%ld|%ld",
                             userId, name, email, password, &createdAt, &updatedAt);
        if (matched != 6) {
            fclose(pUsersFile);
            cleanupUsers(*users, index + 1);
            return LOAD_USERS_DATA_FORMAT_ERROR;
        }

        strncpy((*users)[index]->id, userId, USER_ID_MAX * 2 + 1);
        (*users)[index]->id[USER_ID_MAX * 2] = '\0';

        strncpy((*users)[index]->name, name, USER_NAME_MAX);
        (*users)[index]->name[USER_NAME_MAX - 1] = '\0';

        strncpy((*users)[index]->email, email, USER_EMAIL_MAX);
        (*users)[index]->email[USER_EMAIL_MAX - 1] = '\0';

        strncpy((*users)[index]->password, password, USER_PASSWORD_MAX * 2 + 1);
        (*users)[index]->password[USER_PASSWORD_MAX * 2] = '\0';

        (*users)[index]->createdAt = (time_t)createdAt;
        (*users)[index]->updatedAt = (time_t)updatedAt;

        index++;
    }

    fclose(pUsersFile);
    *usersSize = index; // Update the actual number of users loaded
    return LOAD_USERS_SUCCESS;
}

void cleanupUsers(User **users, size_t usersSize) {
    if (users == NULL) return;
    for (size_t i = 0; i < usersSize; i++)
        free(users[i]);
    free(users);
}

// Append a single user to the users file
int saveUser(User *user) {
    if (!isFileExists("data"))
        if (makeDir("data") == -1)
            return SAVE_USERS_FILE_OPEN_ERROR;

    FILE *file = fopen(USERS_FILE, "a");
    if (!file) return SAVE_USERS_FILE_OPEN_ERROR;

    if (fprintf(file, "%s|%s|%s|%s|%ld|%ld\n",
            user->id,
            user->name,
            user->email,
            user->password,
            (long)user->createdAt,
            (long)user->updatedAt
        ) < 6) {
        fclose(file);
        return SAVE_USERS_UNABLE_TO_WRITE;
    }
    fclose(file);
    return SAVE_USERS_SUCCESS;
}

// Encrypts a file using AES-128-CBC with a password-derived key.
// Output layout: [salt (16B)][IV (16B)][ciphertext].
int encryptFile(const char *filename, const char *password) {
    FILE *inputFile = fopen(filename, "rb");
    if (!inputFile) return ENCRYPTFILE_FILE_ERROR;

    char encFilename[300];
    snprintf(encFilename, sizeof(encFilename), "%s.enc", filename);

    FILE *outputFile = fopen(encFilename, "wb");
    if (!outputFile) {
        fclose(inputFile);
        return ENCRYPTFILE_FILE_ERROR;
    }

    unsigned char salt[SFE_SALT_LEN];
    unsigned char iv[SFE_IV_LEN];
    unsigned char key[SFE_KEY_LEN];

    if (RAND_bytes(salt, SFE_SALT_LEN) != 1 || RAND_bytes(iv, SFE_IV_LEN) != 1) {
        fclose(inputFile);
        fclose(outputFile);
        remove(encFilename);
        return ENCRYPTFILE_CONTEXT_ERROR;
    }

    if (deriveKey(password, salt, key) != 0) {
        fclose(inputFile);
        fclose(outputFile);
        remove(encFilename);
        return ENCRYPTFILE_CONTEXT_ERROR;
    }

    // Write the header (salt + IV) in the clear; it is not secret.
    if (fwrite(salt, 1, SFE_SALT_LEN, outputFile) != SFE_SALT_LEN ||
        fwrite(iv, 1, SFE_IV_LEN, outputFile) != SFE_IV_LEN) {
        OPENSSL_cleanse(key, sizeof(key));
        fclose(inputFile);
        fclose(outputFile);
        remove(encFilename);
        return ENCRYPTFILE_FILE_ERROR;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        OPENSSL_cleanse(key, sizeof(key));
        fclose(inputFile);
        fclose(outputFile);
        remove(encFilename);
        return ENCRYPTFILE_CONTEXT_ERROR;
    }

    if (EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv) != 1) {
        OPENSSL_cleanse(key, sizeof(key));
        EVP_CIPHER_CTX_free(ctx);
        fclose(inputFile);
        fclose(outputFile);
        remove(encFilename);
        return ENCRYPTFILE_CONTEXT_ERROR;
    }

    unsigned char buffer[1024];
    unsigned char cipherText[1024 + EVP_MAX_BLOCK_LENGTH];
    int bytesRead, cipherTextLen;

    while ((bytesRead = fread(buffer, 1, sizeof(buffer), inputFile)) > 0) {
        if (EVP_EncryptUpdate(ctx, cipherText, &cipherTextLen, buffer, bytesRead) != 1) {
            OPENSSL_cleanse(key, sizeof(key));
            EVP_CIPHER_CTX_free(ctx);
            fclose(inputFile);
            fclose(outputFile);
            remove(encFilename);
            return ENCRYPTFILE_ENCRYPTION_ERROR;
        }
        fwrite(cipherText, 1, cipherTextLen, outputFile);
    }

    if (EVP_EncryptFinal_ex(ctx, cipherText, &cipherTextLen) != 1) {
        OPENSSL_cleanse(key, sizeof(key));
        EVP_CIPHER_CTX_free(ctx);
        fclose(inputFile);
        fclose(outputFile);
        remove(encFilename);
        return ENCRYPTFILE_ENCRYPTION_ERROR;
    }
    fwrite(cipherText, 1, cipherTextLen, outputFile);

    OPENSSL_cleanse(key, sizeof(key));
    EVP_CIPHER_CTX_free(ctx);
    fclose(inputFile);
    fclose(outputFile);

    char msg[400];
    snprintf(msg, sizeof(msg), "%s has been encrypted", filename);
    addLog("INFO", msg, ENCRYPTION_LOG_FILE, __FILE__, __func__);

    return ENCRYPTFILE_SUCCESS;
}

// Decrypts a .enc file produced by encryptFile().
int decryptFile(const char *encryptedFileName, const char *password) {
    size_t nameLen = strlen(encryptedFileName);
    if (nameLen < 5 || strcmp(encryptedFileName + nameLen - 4, ".enc") != 0) {
        return DECRYPTFILE_BAD_FORMAT;
    }

    FILE *inputFile = fopen(encryptedFileName, "rb");
    if (!inputFile) return DECRYPTFILE_FILE_ERROR;

    unsigned char salt[SFE_SALT_LEN];
    unsigned char iv[SFE_IV_LEN];
    if (fread(salt, 1, SFE_SALT_LEN, inputFile) != SFE_SALT_LEN ||
        fread(iv, 1, SFE_IV_LEN, inputFile) != SFE_IV_LEN) {
        fclose(inputFile);
        return DECRYPTFILE_BAD_FORMAT;
    }

    char decFilename[300];
    size_t baseLen = nameLen - 4;
    if (baseLen >= sizeof(decFilename)) baseLen = sizeof(decFilename) - 1;
    memcpy(decFilename, encryptedFileName, baseLen);
    decFilename[baseLen] = '\0';

    FILE *outputFile = fopen(decFilename, "wb");
    if (!outputFile) {
        fclose(inputFile);
        return DECRYPTFILE_FILE_ERROR;
    }

    unsigned char key[SFE_KEY_LEN];
    if (deriveKey(password, salt, key) != 0) {
        fclose(inputFile);
        fclose(outputFile);
        remove(decFilename);
        return DECRYPTFILE_CONTEXT_ERROR;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        OPENSSL_cleanse(key, sizeof(key));
        fclose(inputFile);
        fclose(outputFile);
        remove(decFilename);
        return DECRYPTFILE_CONTEXT_ERROR;
    }

    if (EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv) != 1) {
        OPENSSL_cleanse(key, sizeof(key));
        EVP_CIPHER_CTX_free(ctx);
        fclose(inputFile);
        fclose(outputFile);
        remove(decFilename);
        return DECRYPTFILE_CONTEXT_ERROR;
    }

    unsigned char buffer[1024];
    unsigned char plainText[1024 + EVP_MAX_BLOCK_LENGTH];
    int bytesRead, plainTextLen;

    while ((bytesRead = fread(buffer, 1, sizeof(buffer), inputFile)) > 0) {
        if (EVP_DecryptUpdate(ctx, plainText, &plainTextLen, buffer, bytesRead) != 1) {
            OPENSSL_cleanse(key, sizeof(key));
            EVP_CIPHER_CTX_free(ctx);
            fclose(inputFile);
            fclose(outputFile);
            remove(decFilename);
            addLog("ERR", "decryption failed (update)", ENCRYPTION_LOG_FILE, __FILE__, __func__);
            return DECRYPTFILE_DECRYPTION_ERROR;
        }
        fwrite(plainText, 1, plainTextLen, outputFile);
    }

    // A wrong password or a tampered file fails here (PKCS#7 padding check).
    if (EVP_DecryptFinal_ex(ctx, plainText, &plainTextLen) != 1) {
        OPENSSL_cleanse(key, sizeof(key));
        EVP_CIPHER_CTX_free(ctx);
        fclose(inputFile);
        fclose(outputFile);
        remove(decFilename); // do not leave partial/corrupted plaintext behind
        addLog("ERR", "decryption failed (wrong password or tampered file)",
               ENCRYPTION_LOG_FILE, __FILE__, __func__);
        return DECRYPTFILE_DECRYPTION_ERROR;
    }
    fwrite(plainText, 1, plainTextLen, outputFile);

    OPENSSL_cleanse(key, sizeof(key));
    EVP_CIPHER_CTX_free(ctx);
    fclose(inputFile);
    fclose(outputFile);

    char msg[400];
    snprintf(msg, sizeof(msg), "%s has been decrypted", encryptedFileName);
    addLog("INFO", msg, ENCRYPTION_LOG_FILE, __FILE__, __func__);

    return DECRYPTFILE_SUCCESS;
}

int isEmailExists(const char *email) {
    size_t usersSize = 0;
    User **users = NULL;
    int loadCode = loadUsers(&users, &usersSize);
    if (loadCode == LOAD_USERS_FILE_OPEN_ERROR) return 0; // no users file yet => not found
    if (loadCode == LOAD_USERS_MEMORY_ALLOCATION_ERROR) return -1001;
    if (loadCode == LOAD_USERS_DATA_FORMAT_ERROR) return -1002;

    for (size_t i = 0; i < usersSize; i++) {
        if (strcmp(users[i]->email, email) == 0) {
            cleanupUsers(users, usersSize);
            return 1;
        }
    }

    cleanupUsers(users, usersSize);
    return 0;
}

// Get a heap-allocated copy of a user's record by email.
User *getUserInfo(const char *email) {
    User **users = NULL;
    size_t usersSize = 0;
    int loadCode = loadUsers(&users, &usersSize);
    if (loadCode != LOAD_USERS_SUCCESS) return NULL;

    User *user = NULL;

    for (size_t index = 0; index < usersSize; index++) {
        if (strcmp(users[index]->email, email) == 0) {
            user = malloc(sizeof(User));
            if (user == NULL) break;
            memcpy(user, users[index], sizeof(User));
            break;
        }
    }

    cleanupUsers(users, usersSize);
    return user;
}

int createSession(const char *email) {
    if (!isFileExists("data"))
        if (makeDir("data") == -1)
            return SESSION_WRITE_ERROR;

    FILE *sessionFile = fopen(SESSION_FILE, "w");
    if (sessionFile == NULL) return SESSION_WRITE_ERROR;

    fprintf(sessionFile, "%s|%ld\n", email, (long)time(NULL));
    fclose(sessionFile);
    return SESSION_ACTIVE;
}

int getActiveSessionEmail(char *emailOut, size_t size) {
    FILE *sessionFile = fopen(SESSION_FILE, "r");
    if (sessionFile == NULL) return SESSION_NONE;

    char line[USER_EMAIL_MAX + 32] = {0};
    if (!fgets(line, sizeof(line), sessionFile)) {
        fclose(sessionFile);
        return SESSION_READ_ERROR;
    }
    fclose(sessionFile);

    char email[USER_EMAIL_MAX] = {0};
    long startedAt = 0;
    if (sscanf(line, "%99[^|]|%ld", email, &startedAt) != 2) {
        return SESSION_READ_ERROR;
    }

    if (difftime(time(NULL), (time_t)startedAt) > SESSION_TIMEOUT_SECONDS) {
        return SESSION_EXPIRED;
    }

    if (emailOut != NULL && size > 0) {
        strncpy(emailOut, email, size);
        emailOut[size - 1] = '\0';
    }
    return SESSION_ACTIVE;
}

int checkActiveSession() {
    return getActiveSessionEmail(NULL, 0);
}

int computeFileHash(const char *filename, unsigned char *hash_out, unsigned int *hash_len) {
    FILE *file = fopen(filename, "rb");
    if (!file) {
        return -1;
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        fclose(file);
        return -2;
    }

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) {
        EVP_MD_CTX_free(ctx);
        fclose(file);
        return -3;
    }

    unsigned char buffer[4096];
    size_t bytes_read;

    while ((bytes_read = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        if (EVP_DigestUpdate(ctx, buffer, bytes_read) != 1) {
            EVP_MD_CTX_free(ctx);
            fclose(file);
            return -4;
        }
    }

    fclose(file);

    if (EVP_DigestFinal_ex(ctx, hash_out, hash_len) != 1) {
        EVP_MD_CTX_free(ctx);
        return -5;
    }

    EVP_MD_CTX_free(ctx);
    return 0;
}

void printHash(unsigned char *hash, unsigned int hash_length) {
    for (unsigned int i = 0; i < hash_length; ++i) {
        printf("%02x", hash[i]);
    }
    printf("\n");
}

int appendToCsv(const char *csvFileName, const char *fileName, const char *hash) {
    FILE *file = fopen(csvFileName, "a");
    if (file == NULL) {
        return FILE_OPEN_ERROR;
    }

    if (fprintf(file, "%s,%s\n", fileName, hash) < 0) {
        fclose(file);
        return FILE_WRITE_ERROR;
    }

    fclose(file);
    return CSV_SUCCESS;
}

int readFromCsv(const char *csvFileName, const char *fileName, char *hashBuffer, size_t bufferSize) {
    FILE *file = fopen(csvFileName, "r");
    if (file == NULL) {
        return FILE_OPEN_ERROR;
    }

    char line[256];
    while (fgets(line, sizeof(line), file)) {
        char currentFileName[128], currentHash[128];

        if (sscanf(line, "%127[^,],%127s", currentFileName, currentHash) == 2) {
            if (strcmp(currentFileName, fileName) == 0) {
                strncpy(hashBuffer, currentHash, bufferSize - 1);
                hashBuffer[bufferSize - 1] = '\0';
                fclose(file);
                return CSV_SUCCESS;
            }
        }
    }

    fclose(file);
    return FILENAME_NOT_FOUND;
}
