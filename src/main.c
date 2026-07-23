#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>

#include "sfetool.h"
#include "auth.h"
#include "utils.h"
#include "validation_utils.h"

void printHelp() {
    printf("Usage: sfetool [OPTION] [ARGS]\n");
    printf("\nOptions:\n");
    printf("  --register [email]        Register a new account with the specified email.\n");
    printf("  --login [email]           Log in with the specified email.\n");
    printf("  --encrypt [file]          Encrypt a file (requires an active session).\n");
    printf("  --decrypt [file.enc]      Decrypt a .enc file (requires an active session).\n");
    printf("  --help                    Display this help message.\n");
}

// Reads a password from the terminal without echoing it.
static void readPassword(const char *prompt, char *out, size_t size) {
    printf("%s", prompt);
    fflush(stdout);
    disableEcho();
    if (fgets(out, size, stdin) == NULL) {
        out[0] = '\0';
    }
    enableEcho();
    printf("\n");
    out[strcspn(out, "\n")] = '\0';
}

// Resolves the logged-in user and verifies the supplied password. Returns 0 on
// success (email copied into emailOut), or prints an error and returns non-zero.
static int authorize(char *emailOut, size_t emailSize, const char *password) {
    int session = getActiveSessionEmail(emailOut, emailSize);
    if (session != SESSION_ACTIVE) {
        if (session == SESSION_EXPIRED)
            fprintf(stderr, "Error: Your session has expired. Please run: sfetool --login <email>\n");
        else
            fprintf(stderr, "Error: You are not logged in. Please run: sfetool --login <email>\n");
        return 1;
    }

    if (verifyUserPassword(emailOut, password) != 0) {
        fprintf(stderr, "Error: Incorrect password.\n");
        return 1;
    }
    return 0;
}

static int handleEncrypt(const char *filename) {
    char email[USER_EMAIL_MAX];
    char password[USER_PASSWORD_MAX];

    readPassword("Password: ", password, sizeof(password));
    if (authorize(email, sizeof(email), password) != 0) return EXIT_FAILURE;

    // Record the integrity hash of the original file before encrypting it.
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hashLen = 0;
    char hashHex[EVP_MAX_MD_SIZE * 2 + 1];
    int hashOk = (computeFileHash(filename, hash, &hashLen) == 0);
    if (hashOk) byteToHex(hash, (int)hashLen, hashHex);

    int result = encryptFile(filename, password);
    if (result != ENCRYPTFILE_SUCCESS) {
        fprintf(stderr, "Error: Encryption failed (code %d). Check that '%s' exists.\n", result, filename);
        return EXIT_FAILURE;
    }

    if (hashOk) appendToCsv(INTEGRITY_FILE, filename, hashHex);
    printf("Encrypted: %s.enc\n", filename);
    return EXIT_SUCCESS;
}

static int handleDecrypt(const char *encFilename) {
    char email[USER_EMAIL_MAX];
    char password[USER_PASSWORD_MAX];

    readPassword("Password: ", password, sizeof(password));
    if (authorize(email, sizeof(email), password) != 0) return EXIT_FAILURE;

    int result = decryptFile(encFilename, password);
    if (result == DECRYPTFILE_DECRYPTION_ERROR) {
        fprintf(stderr, "Error: Wrong password or the file has been tampered with.\n");
        return EXIT_FAILURE;
    }
    if (result != DECRYPTFILE_SUCCESS) {
        fprintf(stderr, "Error: Decryption failed (code %d).\n", result);
        return EXIT_FAILURE;
    }

    // Derive the recovered file name (strip ".enc") and verify integrity.
    char original[300];
    size_t len = strlen(encFilename);
    size_t baseLen = (len >= 4) ? len - 4 : 0;
    if (baseLen >= sizeof(original)) baseLen = sizeof(original) - 1;
    memcpy(original, encFilename, baseLen);
    original[baseLen] = '\0';

    printf("Decrypted: %s\n", original);

    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hashLen = 0;
    char hashHex[EVP_MAX_MD_SIZE * 2 + 1];
    char storedHex[EVP_MAX_MD_SIZE * 2 + 1];

    if (computeFileHash(original, hash, &hashLen) == 0) {
        byteToHex(hash, (int)hashLen, hashHex);
        if (readFromCsv(INTEGRITY_FILE, original, storedHex, sizeof(storedHex)) == CSV_SUCCESS) {
            if (strcmp(hashHex, storedHex) == 0)
                printf("Integrity: OK (matches the hash recorded at encryption time)\n");
            else
                printf("Integrity: FAILED (the recovered file does not match its original hash)\n");
        } else {
            printf("Integrity: no recorded hash for this file (skipped)\n");
        }
    }
    return EXIT_SUCCESS;
}

int main(int argc, char **args) {
    if (argc < 2) {
        printf("Error: Missing arguments.\n");
        printHelp();
        return EXIT_FAILURE;
    }

    if (strcmp(args[1], "--help") == 0) {
        printHelp();
        return EXIT_SUCCESS;
    }

    if (strcmp(args[1], "--register") == 0) {
        if (argc < 3) {
            printf("Error: Missing email argument for registration.\n");
            return EXIT_FAILURE;
        }

        char name[USER_NAME_MAX];
        char password[USER_PASSWORD_MAX];
        char confirmPassword[USER_PASSWORD_MAX];
        char email[USER_EMAIL_MAX];

        strncpy(email, args[2], USER_EMAIL_MAX);
        email[USER_EMAIL_MAX - 1] = '\0';

        printf("\033[0;34mRegister:\033[0m\n");
        printf("Name: ");
        if (fgets(name, USER_NAME_MAX, stdin) == NULL) return EXIT_FAILURE;
        name[strcspn(name, "\n")] = '\0';

        readPassword("Password: ", password, sizeof(password));
        readPassword("Confirm Password: ", confirmPassword, sizeof(confirmPassword));

        if (strcmp(password, confirmPassword) != 0) {
            printf("Error: Passwords do not match.\n");
            return EXIT_FAILURE;
        }

        int registerResult = registerUser(name, email, password, confirmPassword);
        handleRegisterResult(registerResult);
        return (registerResult == REGISTER_SUCCESS) ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    if (strcmp(args[1], "--login") == 0) {
        if (argc < 3) {
            printf("Error: Missing email argument for login.\n");
            return EXIT_FAILURE;
        }

        char email[USER_EMAIL_MAX];
        char password[USER_PASSWORD_MAX];

        strncpy(email, args[2], USER_EMAIL_MAX);
        email[USER_EMAIL_MAX - 1] = '\0';

        printf("\033[0;34mLogin:\033[0m\n");
        readPassword("Password: ", password, sizeof(password));

        int loginResult = loginUser(email, password);
        handleLoginUser(loginResult);
        return (loginResult == LOGIN_SUCCESS) ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    if (strcmp(args[1], "--encrypt") == 0) {
        if (argc < 3) {
            printf("Error: Missing file argument for encryption.\n");
            return EXIT_FAILURE;
        }
        return handleEncrypt(args[2]);
    }

    if (strcmp(args[1], "--decrypt") == 0) {
        if (argc < 3) {
            printf("Error: Missing file argument for decryption.\n");
            return EXIT_FAILURE;
        }
        return handleDecrypt(args[2]);
    }

    printf("Error: Unknown option '%s'.\n", args[1]);
    printHelp();
    return EXIT_FAILURE;
}
