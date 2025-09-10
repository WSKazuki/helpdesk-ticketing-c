#ifndef AUTH_H
#define AUTH_H

#include <stddef.h>

// Roles supported: "client", "agent", "admin"
// users.txt format: username:password:role\n

// Returns 1 if found and fills out password_out and role_out (buffers provided by caller).
// Returns 0 if no such user, -1 on error.
int auth_load_user(const char* username, char* password_out, size_t pass_len, char* role_out, size_t role_len);

// Register a new user. Returns 0 on success, non-zero on failure.
// On failure, errbuf (if provided) will contain a human-readable message.
int auth_register_user(const char* username, const char* password, const char* role, char* errbuf, size_t errlen);

#endif // AUTH_H
