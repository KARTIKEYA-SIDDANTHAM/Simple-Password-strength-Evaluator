#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_ENTRIES  100
#define MAX_USERNAME 30
#define MAX_PASSWORD 40
#define MAX_STRENGTH 15

/* Bitmask flags for the 5 password criteria */
#define RULE_LENGTH  (1 << 0)
#define RULE_UPPER   (1 << 1)
#define RULE_LOWER   (1 << 2)
#define RULE_DIGIT   (1 << 3)
#define RULE_SPECIAL (1 << 4)
#define ALL_RULES    (RULE_LENGTH | RULE_UPPER | RULE_LOWER | RULE_DIGIT | RULE_SPECIAL)

typedef struct {
    char username[MAX_USERNAME];
    char password[MAX_PASSWORD];
    int score;
    char strength[MAX_STRENGTH];
} PasswordCheck;

/* Safely reads a line without buffer overflow.
 * Returns: 1 = complete line, 0 = truncated (extra input flushed), -1 = EOF/error.
 */
static int readLineSafe(char *buffer, size_t size) {
    if (buffer == NULL || size == 0) {
        return -1;
    }
    if (fgets(buffer, (int)size, stdin) == NULL) {
        buffer[0] = '\0';
        return -1;
    }

    size_t len = strlen(buffer);
    if (len > 0 && buffer[len - 1] == '\n') {
        buffer[len - 1] = '\0';
        return 1;
    }

    int ch = getchar();
    if (ch == '\n' || ch == EOF) {
        return 1; /* Input fit exactly inside the buffer */
    }

    /* Discard remaining characters on the line */
    while (ch != '\n' && ch != EOF) {
        ch = getchar();
    }
    return 0; /* Truncated */
}

static int isWhitespaceOnly(const char *str) {
    for (size_t i = 0; str[i] != '\0'; i++) {
        if (!isspace((unsigned char)str[i])) {
            return 0;
        }
    }
    return 1;
}

static int readIntInRange(const char *prompt, int minVal, int maxVal, int *outVal) {
    char line[32];

    while (1) {
        printf("%s", prompt);
        int status = readLineSafe(line, sizeof(line));
        if (status == -1) {
            return 0;
        }
        if (status == 0 || line[0] == '\0') {
            printf("Invalid input. Enter a whole number between %d and %d.\n", minVal, maxVal);
            continue;
        }

        errno = 0;
        char *endPtr = NULL;
        long val = strtol(line, &endPtr, 10);
        while (*endPtr != '\0' && isspace((unsigned char)*endPtr)) {
            endPtr++;
        }

        if (errno == ERANGE || endPtr == line || *endPtr != '\0' || val < minVal || val > maxVal) {
            printf("Invalid input. Enter a whole number between %d and %d.\n", minVal, maxVal);
            continue;
        }

        *outVal = (int)val;
        return 1;
    }
}

static int getRuleFlags(const char *password) {
    int flags = 0;

    if (strlen(password) >= 8) {
        flags |= RULE_LENGTH;
    }

    for (size_t i = 0; password[i] != '\0'; i++) {
        unsigned char ch = (unsigned char)password[i];
        if (isupper(ch)) {
            flags |= RULE_UPPER;
        } else if (islower(ch)) {
            flags |= RULE_LOWER;
        } else if (isdigit(ch)) {
            flags |= RULE_DIGIT;
        } else if (ispunct(ch)) {
            flags |= RULE_SPECIAL;
        }
    }

    return flags;
}

static int evaluateEntry(PasswordCheck *entry) {
    int flags = getRuleFlags(entry->password);
    int score = 0;

    if (flags & RULE_LENGTH)  score++;
    if (flags & RULE_UPPER)   score++;
    if (flags & RULE_LOWER)   score++;
    if (flags & RULE_DIGIT)   score++;
    if (flags & RULE_SPECIAL) score++;

    entry->score = score;

    if (score <= 2) {
        snprintf(entry->strength, MAX_STRENGTH, "Weak");
    } else if (score <= 4) {
        snprintf(entry->strength, MAX_STRENGTH, "Medium");
    } else {
        snprintf(entry->strength, MAX_STRENGTH, "Strong");
    }

    return flags;
}

static void printMissedRules(int flags) {
    if (flags == ALL_RULES) {
        printf("None");
        return;
    }

    int printed = 0;
    if (!(flags & RULE_LENGTH)) {
        printf("Length >= 8");
        printed = 1;
    }
    if (!(flags & RULE_UPPER)) {
        printf("%sUppercase", printed ? ", " : "");
        printed = 1;
    }
    if (!(flags & RULE_LOWER)) {
        printf("%sLowercase", printed ? ", " : "");
        printed = 1;
    }
    if (!(flags & RULE_DIGIT)) {
        printf("%sDigit", printed ? ", " : "");
        printed = 1;
    }
    if (!(flags & RULE_SPECIAL)) {
        printf("%sSpecial character", printed ? ", " : "");
    }
}

int main(void) {
    PasswordCheck entries[MAX_ENTRIES];
    int count = 0;

    printf("=== Password Strength Evaluator ===\n\n");

    if (!readIntInRange("How many passwords would you like to check (1-100)? ", 1, MAX_ENTRIES, &count)) {
        fprintf(stderr, "\nInput closed unexpectedly.\n");
        return 1;
    }

    for (int i = 0; i < count; i++) {
        printf("\n--- Entry %d of %d ---\n", i + 1, count);

        while (1) {
            printf("Enter username (max %d chars): ", MAX_USERNAME - 1);
            int status = readLineSafe(entries[i].username, sizeof(entries[i].username));
            if (status == -1) {
                fprintf(stderr, "\nInput closed unexpectedly.\n");
                return 1;
            }
            if (status == 0) {
                printf("Warning: Username exceeded %d characters and was truncated.\n", MAX_USERNAME - 1);
            }
            if (entries[i].username[0] == '\0' || isWhitespaceOnly(entries[i].username)) {
                printf("Error: Username cannot be empty.\n");
                continue;
            }
            break;
        }

        while (1) {
            printf("Enter password (max %d chars): ", MAX_PASSWORD - 1);
            int status = readLineSafe(entries[i].password, sizeof(entries[i].password));
            if (status == -1) {
                fprintf(stderr, "\nInput closed unexpectedly.\n");
                return 1;
            }
            if (status == 0) {
                printf("Warning: Password exceeded %d characters and was truncated.\n", MAX_PASSWORD - 1);
            }
            if (entries[i].password[0] == '\0' || isWhitespaceOnly(entries[i].password)) {
                printf("Error: Password cannot be empty or whitespace-only.\n");
                continue;
            }
            break;
        }

        int flags = evaluateEntry(&entries[i]);

        printf("Result -> Score: %d/5 | Strength: %s | Missed: ",
               entries[i].score, entries[i].strength);
        printMissedRules(flags);
        printf("\n");
    }

    int weakCount = 0, mediumCount = 0, strongCount = 0;

    printf("\n=========================== SUMMARY REPORT ===========================\n");
    printf("%-4s %-29s %-7s %-10s %s\n", "No.", "Username", "Score", "Strength", "Missed Rules");
    printf("----------------------------------------------------------------------\n");

    for (int i = 0; i < count; i++) {
        int flags = getRuleFlags(entries[i].password);

        if (entries[i].score <= 2) {
            weakCount++;
        } else if (entries[i].score <= 4) {
            mediumCount++;
        } else {
            strongCount++;
        }

        printf("%-4d %-29s %d/5    %-10s ",
               i + 1, entries[i].username, entries[i].score, entries[i].strength);
        printMissedRules(flags);
        printf("\n");
    }

    printf("----------------------------------------------------------------------\n");
    printf("Total Checked: %d | Weak: %d | Medium: %d | Strong: %d\n",
           count, weakCount, mediumCount, strongCount);
    printf("======================================================================\n");

    return 0;
}
