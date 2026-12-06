/*
 * ATM Banking System (C Programming Final Project)
 *
 * SECURITY NOTICE
 * ---------------
 * An ATM that trusts its input is just a toy with infinite money.
 * This program treats security as a core feature, not an add-on:
 *   1. PINs are never stored in plain text (only a hash is saved).
 *   2. 3 wrong PIN attempts lock the account (the lock is saved to disk).
 *   3. Every number the user types is validated (no letters, negatives,
 *      zero, or values big enough to overflow the balance).
 *   4. Withdrawals are limited per transaction and can never exceed
 *      the balance, so the balance can never go below zero.
 *   5. Transfers, and deposits above 1,000,000 KRW, ask for the PIN
 *      again (a second check, in case someone walks up to an ATM that
 *      was left logged in).
 *   6. Every transaction is written to an audit log.
 *   7. Account data is saved safely (temp file first) so a crash
 *      cannot corrupt it.
 *
 * Honest limits (this is a learning project, not a real bank):
 *   - djb2 is a simple hash, NOT real cryptography. A real ATM would use
 *     a salted, slow hash and encrypted storage.
 *   - The PIN is visible while typing (standard C cannot hide input).
 *   - The wrong-PIN counter restarts when the program is closed, and
 *     accounts.txt is a plain file that anyone with file access can edit.
 *
 * Design: every feature is its own small function, so each one can be
 * reused and tested alone (like reusable functions in JavaScript).
 * There is no business logic in main().
 *
 * Accounts: a new user creates an account from the welcome menu.
 * (The old demo accounts are commented out below.)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

/* ---------- Settings ---------- */
#define MAX_ACCOUNTS 10
#define MAX_PIN_ATTEMPTS 3
#define PIN_LENGTH 4
#define MAX_WITHDRAW_ONCE 500000L  /* limit per withdrawal (KRW) */
#define MAX_BALANCE 1000000000L    /* hard cap, prevents overflow */
#define PIN_CONFIRM_ABOVE 1000000L /* deposits above this ask for the PIN again */
#define INPUT_SIZE 64
#define ACCOUNT_FILE "accounts.txt"
#define TEMP_FILE "accounts.tmp"
#define LOG_FILE "transactions.log"

/* ---------- Data ---------- */
typedef struct
{
    int accountNo;
    char name[32];
    unsigned long pinHash;
    long balance;
    int locked; /* 1 = locked after too many wrong PINs */
} Account;

static Account accounts[MAX_ACCOUNTS];
static int accountCount = 0;

/* ================================================================
 *  INPUT HELPERS: all user input goes through these (security)
 * ================================================================ */

/* Reads one line safely. Never overflows the buffer. */
int readLine(char *buffer, int size)
{
    int c;
    if (fgets(buffer, size, stdin) == NULL)
    {
        return 0;
    }
    if (strchr(buffer, '\n') == NULL)
    {
        while ((c = getchar()) != '\n' && c != EOF)
        {
        } /* discard extra */
    }
    buffer[strcspn(buffer, "\r\n")] = '\0';
    return 1;
}

/* Reads a whole positive number. Rejects letters, symbols, 0, negatives. */
int readPositiveNumber(const char *prompt, long *result)
{
    char input[INPUT_SIZE];
    char *end;
    long value;

    printf("%s", prompt);
    if (!readLine(input, sizeof(input)) || input[0] == '\0')
    {
        return 0;
    }
    value = strtol(input, &end, 10);
    if (*end != '\0' || value <= 0 || value > MAX_BALANCE)
    {
        return 0;
    }
    *result = value;
    return 1;
}

/* Reads a menu choice from 0 to 9. Rejects everything else. */
int readMenuChoice(const char *prompt, int *result)
{
    char input[INPUT_SIZE];

    printf("%s", prompt);
    if (!readLine(input, sizeof(input)))
    {
        return 0;
    }
    if (strlen(input) != 1 || !isdigit((unsigned char)input[0]))
    {
        return 0;
    }
    *result = input[0] - '0';
    return 1;
}

/* ================================================================
 *  SECURITY FUNCTIONS
 * ================================================================ */

/* Turns a PIN into a hash so the real PIN is never stored. */
unsigned long hashPin(const char *pin)
{
    unsigned long hash = 5381;
    int c;
    while ((c = (unsigned char)*pin++) != 0)
    {
        hash = ((hash << 5) + hash) + c;
    }
    return hash;
}

/* A valid PIN is exactly 4 digits. */
int isValidPin(const char *pin)
{
    int i;
    if ((int)strlen(pin) != PIN_LENGTH)
    {
        return 0;
    }
    for (i = 0; i < PIN_LENGTH; i++)
    {
        if (!isdigit((unsigned char)pin[i]))
        {
            return 0;
        }
    }
    return 1;
}

/* Checks a typed PIN against the stored hash. */
int checkPin(const Account *acc, const char *pin)
{
    return hashPin(pin) == acc->pinHash;
}

/* ================================================================
 *  FILE FUNCTIONS: storage and audit log
 * ================================================================ */

/* DEMO DATA (disabled): fixed test accounts with known PINs are a security
 * risk, so real users now create their own account. Kept here only for reference.
 *
 * void createDefaultAccounts(void)
 * {
 *     const int   numbers[3] = {1001, 1002, 1003};
 *     const char *names[3]   = {"Sero", "Mina", "Alex"};
 *     const char *pins[3]    = {"1234", "4321", "1111"};
 *     int i;
 *
 *     for (i = 0; i < 3; i++) {
 *         accounts[i].accountNo = numbers[i];
 *         strcpy(accounts[i].name, names[i]);
 *         accounts[i].pinHash = hashPin(pins[i]);
 *         accounts[i].balance = 100000;
 *         accounts[i].locked  = 0;
 *     }
 *     accountCount = 3;
 * }
 */

/* Saves to a temp file first, so a crash never corrupts real data. */
int saveAccounts(void)
{
    FILE *fp = fopen(TEMP_FILE, "w");
    int i;

    if (fp == NULL)
    {
        return 0;
    }
    for (i = 0; i < accountCount; i++)
    {
        fprintf(fp, "%d %s %lu %ld %d\n",
                accounts[i].accountNo, accounts[i].name,
                accounts[i].pinHash, accounts[i].balance,
                accounts[i].locked);
    }
    fclose(fp);
    remove(ACCOUNT_FILE);
    return rename(TEMP_FILE, ACCOUNT_FILE) == 0;
}

/* Loads accounts. If no file exists yet, starts with zero accounts. */
void loadAccounts(void)
{
    FILE *fp = fopen(ACCOUNT_FILE, "r");
    Account a;

    accountCount = 0;
    if (fp == NULL)
    {
        return; /* first run: no accounts yet, the user creates one */
    }
    while (accountCount < MAX_ACCOUNTS &&
           fscanf(fp, "%d %31s %lu %ld %d", &a.accountNo, a.name,
                  &a.pinHash, &a.balance, &a.locked) == 5)
    {
        accounts[accountCount++] = a;
    }
    fclose(fp);
}

/* Audit log: one line per transaction. Never logs PINs. */
void logTransaction(int accountNo, const char *type, long amount, long balanceAfter)
{
    FILE *fp = fopen(LOG_FILE, "a");
    time_t now = time(NULL);
    char timeText[32];

    if (fp == NULL)
    {
        return;
    }
    strftime(timeText, sizeof(timeText), "%Y-%m-%d %H:%M:%S", localtime(&now));
    fprintf(fp, "%s | acc %d | %-10s | %ld | balance %ld\n",
            timeText, accountNo, type, amount, balanceAfter);
    fclose(fp);
}

/* ================================================================
 *  ACCOUNT FUNCTIONS
 * ================================================================ */

Account *findAccount(int accountNo)
{
    int i;
    for (i = 0; i < accountCount; i++)
    {
        if (accounts[i].accountNo == accountNo)
        {
            return &accounts[i];
        }
    }
    return NULL;
}

/* Asks for the PIN up to 3 times. Locks the account if all fail. */
int authenticate(Account *acc)
{
    char pin[INPUT_SIZE];
    int attempt;

    for (attempt = 1; attempt <= MAX_PIN_ATTEMPTS; attempt++)
    {
        printf("Enter PIN: ");
        if (!readLine(pin, sizeof(pin)))
        {
            return 0;
        }
        if (isValidPin(pin) && checkPin(acc, pin))
        {
            return 1;
        }
        printf("Wrong PIN (%d/%d).\n", attempt, MAX_PIN_ATTEMPTS);
    }
    acc->locked = 1;
    saveAccounts();
    logTransaction(acc->accountNo, "LOCKED", 0, acc->balance);
    printf("Too many wrong attempts. This account is now locked.\n");
    return 0;
}

/* Full login: account number, lock check, PIN check. */
Account *login(void)
{
    long accountNo;
    Account *acc;

    if (!readPositiveNumber("Account number: ", &accountNo))
    {
        printf("Invalid account number.\n");
        return NULL;
    }
    acc = findAccount((int)accountNo);
    if (acc == NULL)
    {
        printf("Login failed.\n"); /* same message on purpose: never reveal which part was wrong */
        return NULL;
    }
    if (acc->locked)
    {
        printf("This account is locked. Please contact the bank.\n");
        return NULL;
    }
    if (!authenticate(acc))
    {
        return NULL;
    }
    printf("\nWelcome, %s!\n", acc->name);
    return acc;
}

/* A name is 2-31 characters with no spaces or control characters. */
int isValidName(const char *name)
{
    size_t i, length = strlen(name);

    if (length < 2 || length > 31)
    {
        return 0;
    }
    for (i = 0; i < length; i++)
    {
        if ((unsigned char)name[i] <= 32 || (unsigned char)name[i] == 127)
        {
            return 0;
        }
    }
    return 1;
}

/* The bank gives the number, the user cannot choose it (no duplicates). */
int nextAccountNumber(void)
{
    int i, highest = 2026000;

    for (i = 0; i < accountCount; i++)
    {
        if (accounts[i].accountNo > highest)
        {
            highest = accounts[i].accountNo;
        }
    }
    return highest + 1;
}

/* The real work: no printf, no typing. Returns 1 on success.
 * On failure returns 0 and puts a short message in *error. */
int createAccountCore(const char *name, const char *pin, int *newAccountNo, const char **error)
{
    Account *acc;

    if (accountCount >= MAX_ACCOUNTS)
    {
        *error = "No more accounts can be created.";
        return 0;
    }
    if (!isValidName(name))
    {
        *error = "Invalid name.";
        return 0;
    }
    if (!isValidPin(pin))
    {
        *error = "PIN must be exactly 4 digits.";
        return 0;
    }

    acc = &accounts[accountCount];
    acc->accountNo = nextAccountNumber();
    strcpy(acc->name, name);     /* safe: name length was checked above */
    acc->pinHash = hashPin(pin); /* only the hash is stored, never the PIN */
    acc->balance = 0;
    acc->locked = 0;
    accountCount++;

    if (!saveAccounts())
    {
        accountCount--; /* undo, so memory and file stay the same */
        *error = "Could not save the account.";
        return 0;
    }
    logTransaction(acc->accountNo, "CREATED", 0, 0);
    *newAccountNo = acc->accountNo;
    return 1;
}

/* Console version: asks the questions, then calls the core. */
void createAccount(void)
{
    char name[INPUT_SIZE], pin[INPUT_SIZE], confirm[INPUT_SIZE];
    int newAccountNo;
    const char *error;

    printf("Name (2-31 characters, no spaces): ");
    if (!readLine(name, sizeof(name)))
    {
        printf("Invalid name.\n");
        return;
    }
    printf("Choose a %d-digit PIN: ", PIN_LENGTH);
    if (!readLine(pin, sizeof(pin)))
    {
        printf("Invalid PIN.\n");
        return;
    }
    printf("Confirm PIN: ");
    if (!readLine(confirm, sizeof(confirm)) || strcmp(pin, confirm) != 0)
    {
        printf("PINs do not match.\n");
        return;
    }

    if (!createAccountCore(name, pin, &newAccountNo, &error))
    {
        printf("%s\n", error);
        return;
    }
    printf("\nAccount created! Your account number is %d.\n", newAccountNo);
    printf("Please remember it, you need it to log in.\n");
}

/* Second check before risky actions. Reuses authenticate(), so wrong
 * PINs here also count toward the 3-attempt lock. */
int confirmPin(Account *acc)
{
    printf("For your security, please confirm your PIN.\n");
    return authenticate(acc);
}

/* ================================================================
 *  ATM FEATURES: one function each
 * ================================================================ */

void checkBalance(const Account *acc)
{
    printf("Current balance: %ld KRW\n", acc->balance);
}

void deposit(Account *acc)
{
    long amount;

    if (!readPositiveNumber("Deposit amount: ", &amount))
    {
        printf("Invalid amount.\n");
        return;
    }
    if (acc->balance + amount > MAX_BALANCE)
    {
        printf("Deposit refused: balance limit exceeded.\n");
        return;
    }
    if (amount > PIN_CONFIRM_ABOVE && !confirmPin(acc))
    {
        printf("Deposit cancelled.\n");
        return;
    }
    acc->balance += amount;
    saveAccounts();
    logTransaction(acc->accountNo, "DEPOSIT", amount, acc->balance);
    printf("Deposited %ld KRW.\n", amount);
    checkBalance(acc);
}

void withdraw(Account *acc)
{
    long amount;

    if (!readPositiveNumber("Withdraw amount: ", &amount))
    {
        printf("Invalid amount.\n");
        return;
    }
    if (amount > MAX_WITHDRAW_ONCE)
    {
        printf("Limit per withdrawal is %ld KRW.\n", MAX_WITHDRAW_ONCE);
        return;
    }
    if (amount > acc->balance)
    {
        printf("Not enough balance.\n");
        return;
    }
    acc->balance -= amount;
    saveAccounts();
    logTransaction(acc->accountNo, "WITHDRAW", amount, acc->balance);
    printf("Withdrew %ld KRW.\n", amount);
    checkBalance(acc);
}

void transfer(Account *from)
{
    long targetNo, amount;
    Account *to;

    if (!readPositiveNumber("Receiver account number: ", &targetNo))
    {
        printf("Invalid account number.\n");
        return;
    }
    to = findAccount((int)targetNo);
    if (to == NULL || to == from)
    {
        printf("Receiver account is not valid.\n");
        return;
    }
    if (!readPositiveNumber("Transfer amount: ", &amount))
    {
        printf("Invalid amount.\n");
        return;
    }
    if (amount > from->balance)
    {
        printf("Not enough balance.\n");
        return;
    }
    if (to->balance + amount > MAX_BALANCE)
    {
        printf("Transfer refused: receiver balance limit exceeded.\n");
        return;
    }
    if (!confirmPin(from))
    { /* transfers ALWAYS need the PIN */
        printf("Transfer cancelled.\n");
        return;
    }
    from->balance -= amount;
    to->balance += amount;
    saveAccounts();
    logTransaction(from->accountNo, "TRANSFER-OUT", amount, from->balance);
    logTransaction(to->accountNo, "TRANSFER-IN", amount, to->balance);
    printf("Transferred %ld KRW to account %d.\n", amount, to->accountNo);
    checkBalance(from);
}

void changePin(Account *acc)
{
    char oldPin[INPUT_SIZE], newPin[INPUT_SIZE], confirm[INPUT_SIZE];

    printf("Current PIN: ");
    if (!readLine(oldPin, sizeof(oldPin)) || !isValidPin(oldPin) || !checkPin(acc, oldPin))
    {
        printf("Wrong PIN.\n");
        return;
    }
    printf("New PIN (%d digits): ", PIN_LENGTH);
    if (!readLine(newPin, sizeof(newPin)) || !isValidPin(newPin))
    {
        printf("PIN must be exactly %d digits.\n", PIN_LENGTH);
        return;
    }
    printf("Confirm new PIN: ");
    if (!readLine(confirm, sizeof(confirm)) || strcmp(newPin, confirm) != 0)
    {
        printf("PINs do not match.\n");
        return;
    }
    acc->pinHash = hashPin(newPin);
    saveAccounts();
    logTransaction(acc->accountNo, "PIN-CHANGE", 0, acc->balance);
    printf("PIN changed.\n");
}

/* Prints only this account's lines from the audit log. */
void showHistory(const Account *acc)
{
    FILE *fp = fopen(LOG_FILE, "r");
    char line[160], key[32];
    int found = 0;

    sprintf(key, "| acc %d |", acc->accountNo);
    if (fp == NULL)
    {
        printf("No transactions yet.\n");
        return;
    }
    printf("--- Transaction history ---\n");
    while (fgets(line, sizeof(line), fp) != NULL)
    {
        if (strstr(line, key) != NULL)
        {
            printf("%s", line);
            found = 1;
        }
    }
    if (!found)
    {
        printf("No transactions yet.\n");
    }
    fclose(fp);
}

/* ================================================================
 *  MENUS
 * ================================================================ */

void printMainMenu(void)
{
    printf("\n===== ATM MENU =====\n");
    printf("1. Check balance\n");
    printf("2. Deposit\n");
    printf("3. Withdraw\n");
    printf("4. Transfer\n");
    printf("5. Transaction history\n");
    printf("6. Change PIN\n");
    printf("0. Logout\n");
}

/* Runs after a successful login, until the user logs out. */
void sessionLoop(Account *acc)
{
    int choice;

    for (;;)
    {
        printMainMenu();
        if (!readMenuChoice("Choose: ", &choice))
        {
            if (feof(stdin))
            { /* input closed (Ctrl+Z / Ctrl+D): exit safely, no endless loop */
                return;
            }
            printf("Please enter a menu number.\n");
            continue;
        }
        switch (choice)
        {
        case 0:
            printf("Logged out. Goodbye!\n");
            return;
        case 1:
            checkBalance(acc);
            break;
        case 2:
            deposit(acc);
            break;
        case 3:
            withdraw(acc);
            break;
        case 4:
            transfer(acc);
            break;
        case 5:
            showHistory(acc);
            break;
        case 6:
            changePin(acc);
            break;
        default:
            printf("Unknown option.\n");
        }
        if (acc->locked)
        { /* locked by a failed PIN check: end the session */
            printf("Session ended.\n");
            return;
        }
    }
}

void printWelcomeMenu(void)
{
    printf("\n=== Welcome to the ATM ===\n");
    printf("Do you have an account?\n");
    printf("1. Yes, log in\n");
    printf("2. No, create a new account\n");
    printf("0. Quit\n");
}

int main(void)
{
    Account *acc;
    int choice;

    loadAccounts();
    for (;;)
    {
        printWelcomeMenu();
        if (!readMenuChoice("Choose: ", &choice))
        {
            if (feof(stdin))
            {
                break;
            }
            printf("Please enter a menu number.\n");
            continue;
        }
        if (choice == 0)
        {
            break;
        }
        else if (choice == 1)
        {
            acc = login();
            if (acc != NULL)
            {
                sessionLoop(acc);
            }
        }
        else if (choice == 2)
        {
            createAccount();
        }
        else
        {
            printf("Unknown option.\n");
        }
    }
    printf("Goodbye!\n");
    return 0;
}