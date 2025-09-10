#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <time.h>
#include <signal.h>
#include "ticket.h"
#include "auth.h"

#define PORT 26401
#define BUFFER_SIZE 1024

void to_upper(char *str) {
    for (int i = 0; str[i]; i++)
        str[i] = toupper((unsigned char)str[i]);
}

int get_next_ticket_id() {
    FILE *file = fopen("tickets.txt", "r");
    int used_ids[1000] = {0};
    int id;

    if (!file)
        return 0;

    while (fscanf(file, "ID: %d\n", &id) == 1) {
        if (id >= 0 && id < 1000)
            used_ids[id] = 1;

        char line[BUFFER_SIZE];
        while (fgets(line, sizeof(line), file)) {
            if (strstr(line, "-------------------------"))
                break;
        }
    }
    fclose(file);

    for (int i = 0; i < 1000; i++) {
        if (!used_ids[i])
            return i;
    }
    return -1;
}

int authenticate(char *username, char *password, char *role_out) {
    FILE *fp = fopen("users.txt", "r");
    if (!fp) return 0;

    char line[128];
    char file_user[50], file_pass[50], file_role[20];

    while (fgets(line, sizeof(line), fp)) {
        sscanf(line, "%49[^:]:%49[^:]:%19s", file_user, file_pass, file_role);
        if (strcmp(username, file_user) == 0 && strcmp(password, file_pass) == 0) {
            strcpy(role_out, file_role);
            fclose(fp);
            return 1;
        }
    }

    fclose(fp);
    return 0;
}

static void strtolower_inplace(char *s) {
    for (int i = 0; s && s[i]; ++i) s[i] = (char)tolower((unsigned char)s[i]);
}

void handle_client(int new_socket) {
    char buffer[BUFFER_SIZE] = {0};
    char username[50] = {0}, password[50] = {0}, role[20] = {0};

    /*
     * INITIAL PHASE: accept either
     *  - REGISTER <username> <password> <role>
     *  - or credentials "username:password"
     * We loop until we get valid credentials or the client disconnects.
     */
    while (1) {
        int n0 = recv(new_socket, buffer, BUFFER_SIZE, 0);
        if (n0 <= 0) {
            close(new_socket);
            return;
        }
        buffer[n0] = '\0';

        /* Handle REGISTER command before any uppercasing */
        if (strncmp(buffer, "REGISTER ", 9) == 0 ||
            strncmp(buffer, "register ", 9) == 0 ||
            strncmp(buffer, "Register ", 9) == 0) {

            char u[64], p[128], r[32];
            if (sscanf(buffer + 9, "%63s %127s %31s", u, p, r) == 3) {
                strtolower_inplace(r); /* normalize role */
                char err[128] = {0};
                int rc = auth_register_user(u, p, r, err, sizeof(err));
                if (rc == 0) {
                    const char* ok = "OK Registered.\n";
                    send(new_socket, ok, strlen(ok), 0);
                } else {
                    char msg[200];
                    snprintf(msg, sizeof(msg), "ERR %s\n", err[0] ? err : "Registration failed.");
                    send(new_socket, msg, strlen(msg), 0);
                }
            } else {
                const char* bad = "ERR Usage: REGISTER <username> <password> <role>\n";
                send(new_socket, bad, strlen(bad), 0);
            }
            /* Continue waiting for either another REGISTER or credentials */
            memset(buffer, 0, sizeof(buffer));
            continue;
        }

        /* Otherwise, expect credentials "username:password" */
        if (sscanf(buffer, "%49[^:]:%49s", username, password) == 2) {
            if (authenticate(username, password, role)) {
                char auth_success[BUFFER_SIZE];
                sprintf(auth_success, "OK:%s", role);
                send(new_socket, auth_success, strlen(auth_success), 0);
                printf("User '%s' authenticated as %s\n", username, role);
                break; /* proceed to command loop */
            } else {
                char* auth_fail = (char*)"Authentication failed";
                send(new_socket, auth_fail, strlen(auth_fail), 0);
                printf("Authentication failed for user '%s'\n", username);
                close(new_socket);
                return;
            }
        } else {
            const char* msg = "ERR Send credentials as username:password or use REGISTER <u> <p> <role>\n";
            send(new_socket, msg, strlen(msg), 0);
            memset(buffer, 0, sizeof(buffer));
            continue;
        }
    }

    /*
     * COMMAND LOOP (authenticated)
     */
    while (1) {
        memset(buffer, 0, BUFFER_SIZE);
        int n = recv(new_socket, buffer, BUFFER_SIZE, 0);
        if (n <= 0) break;

        buffer[n] = '\0';

        /* Allow REGISTER even after auth (optional, harmless). Parse before uppercasing. */
        if (strncmp(buffer, "REGISTER ", 9) == 0 ||
            strncmp(buffer, "register ", 9) == 0 ||
            strncmp(buffer, "Register ", 9) == 0) {

            char u[64], p[128], r[32];
            if (sscanf(buffer + 9, "%63s %127s %31s", u, p, r) == 3) {
                strtolower_inplace(r);
                char err[128] = {0};
                int rc = auth_register_user(u, p, r, err, sizeof(err));
                if (rc == 0) {
                    const char* ok = "OK Registered.\n";
                    send(new_socket, ok, strlen(ok), 0);
                } else {
                    char msg[200];
                    snprintf(msg, sizeof(msg), "ERR %s\n", err[0] ? err : "Registration failed.");
                    send(new_socket, msg, strlen(msg), 0);
                }
            } else {
                const char* bad = "ERR Usage: REGISTER <username> <password> <role>\n";
                send(new_socket, bad, strlen(bad), 0);
            }
            continue;
        }

        to_upper(buffer);

        if (strcmp(role, "client") == 0) {
            if (strncmp(buffer, "CREATE", 6) == 0) {
                Ticket ticket;
                recv(new_socket, (char*)&ticket, sizeof(Ticket), 0);

                ticket.id = get_next_ticket_id();
                ticket.status = OPEN;
                strcpy(ticket.assigned_agent, "Unassigned");

                FILE* fp = fopen("tickets.txt", "a");
                if (fp) {
                    fprintf(fp,
                        "ID: %d\n"
                        "User: %s\n"
                        "Title: %s\n"
                        "Description: %s\n"
                        "Priority: %d\n"
                        "Status: %s\n"
                        "Assigned Agent: %s\n"
                        "Date Created: %s\n"
                        "-------------------------\n",
                        ticket.id, ticket.username, ticket.title, ticket.description, ticket.priority,
                        get_status_label(ticket.status), ticket.assigned_agent, ticket.date_created);
                    fclose(fp);
                }

                printf("Ticket received from '%s': %s\n", ticket.username, ticket.title);
            }

            else if (strncmp(buffer, "VIEW", 4) == 0) {
                FILE *fp = fopen("tickets.txt", "r");
                char ticket_line[BUFFER_SIZE];
                char result[2048] = "";
                int found = 0;

                if (fp) {
                    while (fgets(ticket_line, sizeof(ticket_line), fp)) {
                        if (strstr(ticket_line, "User: ") && strstr(ticket_line, username)) {
                            found = 1;
                        }
                        if (found) {
                            strncat(result, ticket_line, sizeof(result) - strlen(result) - 1);
                            if (strstr(ticket_line, "-------------------------")) {
                                found = 0;
                            }
                        }
                    }
                    fclose(fp);
                }

                if (strlen(result) == 0) {
                    strcpy(result, "No tickets found for your user.\n");
                }

                send(new_socket, result, strlen(result), 0);
            }

            else if (strncmp(buffer, "SEARCH", 6) == 0) {
                char title_to_find[MAX_TITLE];
                memset(title_to_find, 0, MAX_TITLE);
                recv(new_socket, title_to_find, MAX_TITLE, 0);

                FILE *fp = fopen("tickets.txt", "r");
                char line[BUFFER_SIZE];
                char result[2048] = "";
                int found = 0;
                int capture = 0;

                if (fp) {
                    while (fgets(line, sizeof(line), fp)) {
                        if (strncmp(line, "Title: ", 7) == 0 && strstr(line, title_to_find)) {
                            found = 1;
                            capture = 1;
                        }

                        if (capture) {
                            strncat(result, line, sizeof(result) - strlen(result) - 1);
                            if (strstr(line, "-------------------------")) {
                                capture = 0;
                            }
                        }
                    }
                    fclose(fp);
                }

                if (!found) {
                    strcpy(result, "No matching ticket found.\n");
                }

                send(new_socket, result, strlen(result), 0);
            }

            else if (strncmp(buffer, "QUIT", 4) == 0) {
                printf("Client '%s' disconnected.\n", username);
                break;
            }
        }

        else if (strcmp(role, "agent") == 0) {
            if (strncmp(buffer, "LIST", 4) == 0) {
                FILE *fp = fopen("tickets.txt", "r");
                char line[BUFFER_SIZE];
                char result[2048] = "";

                if (fp) {
                    while (fgets(line, sizeof(line), fp)) {
                        strncat(result, line, sizeof(result) - strlen(result) - 1);
                    }
                    fclose(fp);
                } else {
                    strcpy(result, "Could not open tickets.txt\n");
                }

                send(new_socket, result, strlen(result), 0);
            }

            else if (strncmp(buffer, "ASSIGN", 6) == 0) {
                int id;
                char agent_name[50];
                int scanned = sscanf(buffer + 7, "%d %49s", &id, agent_name);

                if (scanned < 2) {
                    send(new_socket, "Invalid ASSIGN format. Use: ASSIGN <id> <agent_name>\n", 52, 0);
                    continue;
                }

                FILE *fp = fopen("tickets.txt", "r");
                FILE *tmp = fopen("temp.txt", "w");

                char line[BUFFER_SIZE];
                int inside = 0;
                int match_id = 0;
                char result[100] = "Ticket not found.\n";

                if (fp && tmp) {
                    while (fgets(line, sizeof(line), fp)) {
                        if (strncmp(line, "ID: ", 4) == 0) {
                            sscanf(line, "ID: %d", &match_id);
                            inside = (match_id == id);
                        }

                        if (inside && strncmp(line, "Assigned Agent: ", 16) == 0) {
                            fprintf(tmp, "Assigned Agent: %s\n", agent_name);
                            inside = 0;
                            sprintf(result, "Ticket %d assigned to %s.\n", id, agent_name);
                        } else {
                            fputs(line, tmp);
                        }
                    }
                    fclose(fp);
                    fclose(tmp);
                    remove("tickets.txt");
                    rename("temp.txt", "tickets.txt");
                }

                send(new_socket, result, strlen(result), 0);
            }

            else if (strncmp(buffer, "UPDATE", 6) == 0) {
                int id, status;
                sscanf(buffer + 7, "%d %d", &id, &status);
                FILE *fp = fopen("tickets.txt", "r");
                FILE *tmp = fopen("temp.txt", "w");

                char line[BUFFER_SIZE];
                int inside = 0;
                char result[100] = "Ticket not found.\n";

                if (fp && tmp) {
                    while (fgets(line, sizeof(line), fp)) {
                        if (strncmp(line, "ID: ", 4) == 0) {
                            int current_id;
                            sscanf(line, "ID: %d", &current_id);
                            inside = (current_id == id);
                        }

                        if (inside && strncmp(line, "Status: ", 8) == 0) {
                            fprintf(tmp, "Status: %s\n", get_status_label(status));
                            inside = 0;
                            sprintf(result, "Ticket %d status updated.\n", id);
                        } else {
                            fputs(line, tmp);
                        }
                    }
                    fclose(fp);
                    fclose(tmp);
                    remove("tickets.txt");
                    rename("temp.txt", "tickets.txt");
                }

                send(new_socket, result, strlen(result), 0);
            }

            else if (strncmp(buffer, "DELETE", 6) == 0) {
                int id;
                int scanned = sscanf(buffer + 7, "%d", &id);

                if (scanned < 1) {
                    send(new_socket, "Invalid DELETE format. Use: DELETE <id>\n", 40, 0);
                    continue;
                }

                FILE *fp = fopen("tickets.txt", "r");
                FILE *tmp = fopen("temp.txt", "w");

                char line[BUFFER_SIZE];
                int inside = 0;
                int match_id = 0;
                int deleted = 0;

                if (fp && tmp) {
                    while (fgets(line, sizeof(line), fp)) {
                        if (strncmp(line, "ID: ", 4) == 0) {
                            sscanf(line, "ID: %d", &match_id);
                            inside = (match_id == id);
                        }

                        if (!inside) {
                            fputs(line, tmp);
                        }

                        if (strstr(line, "-------------------------")) {
                            if (inside) deleted = 1;
                            inside = 0;
                        }
                    }
                    fclose(fp);
                    fclose(tmp);
                    remove("tickets.txt");
                    rename("temp.txt", "tickets.txt");
                }

                if (deleted) {
                    char response[100];
                    sprintf(response, "Ticket %d deleted successfully.\n", id);
                    send(new_socket, response, strlen(response), 0);
                } else {
                    send(new_socket, "Ticket not found.\n", 19, 0);
                }
            }

            else if (strncmp(buffer, "QUIT", 4) == 0) {
                printf("Agent '%s' disconnected.\n", username);
                break;
            }

            else {
                send(new_socket, "Invalid command.\n", 18, 0);
            }
        }
    }

    close(new_socket);
    exit(0);
}

int main() {
    int server_fd, new_socket;
    struct sockaddr_in address;
    socklen_t addrlen = sizeof(address);

    signal(SIGCHLD, SIG_IGN);

    if ((server_fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        perror("Socket creation failed");
        return 1;
    }

    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(PORT);

    if (bind(server_fd, (struct sockaddr*)&address, sizeof(address)) < 0) {
        perror("Bind failed");
        close(server_fd);
        return 1;
    }

    if (listen(server_fd, 5) < 0) {
        perror("Listen failed");
        close(server_fd);
        return 1;
    }

    printf("Server listening on port %d...\n", PORT);

    while (1) {
        new_socket = accept(server_fd, (struct sockaddr*)&address, &addrlen);
        if (new_socket < 0) {
            perror("Accept failed");
            continue;
        }

        int pid = fork();
        if (pid == 0) {
            close(server_fd);
            handle_client(new_socket);
        } else if (pid > 0) {
            close(new_socket);
        } else {
            perror("Fork failed");
        }
    }

    close(server_fd);
    return 0;
}
