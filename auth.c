#include "auth.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>

static const char* USERS_FILE = "users.txt";

static int is_valid_username(const char* u) {
    if (!u || !*u) return 0;
    size_t n = strlen(u);
    if (n < 3 || n > 32) return 0;
    for (size_t i=0;i<n;i++) {
        char c = u[i];
        if (!(isalnum((unsigned char)c) || c=='_' || c=='-')) return 0;
    }
    return 1;
}

static int is_valid_password(const char* p) {
    if (!p || !*p) return 0;
    size_t n = strlen(p);
    return n >= 6 && n <= 64;
}

static int is_valid_role(const char* r) {
    if (!r) return 0;
    return strcmp(r,"client")==0 || strcmp(r,"agent")==0 || strcmp(r,"admin")==0;
}

int auth_load_user(const char* username, char* password_out, size_t pass_len, char* role_out, size_t role_len) {
    FILE* f = fopen(USERS_FILE, "r");
    if (!f) return -1;
    char line[256];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        char u[128], p[128], role[64];
        if (sscanf(line, "%127[^:]:%127[^:]:%63s", u, p, role) == 3) {
            if (strcmp(u, username) == 0) {
                if (password_out && pass_len) { strncpy(password_out, p, pass_len-1); password_out[pass_len-1]='\0'; }
                if (role_out && role_len) { strncpy(role_out, role, role_len-1); role_out[role_len-1]='\0'; }
                found = 1;
                break;
            }
        }
    }
    fclose(f);
    return found ? 1 : 0;
}

int auth_register_user(const char* username, const char* password, const char* role, char* errbuf, size_t errlen) {
    if (!is_valid_username(username)) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Invalid username. Use 3-32 chars: letters, numbers, _ or -");
        return 1;
    }
    if (!is_valid_password(password)) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Invalid password. Use 6-64 chars.");
        return 2;
    }
    if (!is_valid_role(role)) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Invalid role. Allowed: client, agent, admin.");
        return 3;
    }

    // Check duplicates
    char existing_pass[128], existing_role[64];
    int ret = auth_load_user(username, existing_pass, sizeof(existing_pass), existing_role, sizeof(existing_role));
    if (ret == 1) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Username already exists.");
        return 4;
    } else if (ret == -1) {
        // users.txt might not exist yet; we will create it.
    }

    // Append new user
    FILE* f = fopen(USERS_FILE, "a");
    if (!f) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Cannot open users.txt for writing.");
        return 5;
    }
    fprintf(f, "%s:%s:%s\n", username, password, role);
    fclose(f);
    return 0;
}
