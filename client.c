#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>             
#include <sys/socket.h>         
#include <arpa/inet.h>          
#include <netinet/in.h>         
#include <time.h>
#include <ctype.h>              
#include "ticket.h"

#define PORT 26401
#define BUFFER_SIZE 1024

void to_upper(char *str) {
    for (int i = 0; str[i]; i++)
        str[i] = toupper((unsigned char)str[i]);
}

int main() {
    int sock;
    struct sockaddr_in server_addr;
    char buffer[BUFFER_SIZE] = {0}, username[50], password[50];

    if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        perror("Socket failed");
        return 1;
    }

    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(PORT);
    server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    if (connect(sock, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        perror("Connection failed");
        close(sock);
        return 1;
    }

    printf("Username: ");
    scanf("%49s", username);
    printf("Password: ");
    scanf("%49s", password);

    sprintf(buffer, "%s:%s", username, password);
    send(sock, buffer, strlen(buffer), 0);

    memset(buffer, 0, BUFFER_SIZE);
    int valread = recv(sock, buffer, BUFFER_SIZE, 0);
    if (valread > 0) {
        buffer[valread] = '\0';

        if (strncmp(buffer, "OK", 2) == 0) {
            char* role = strchr(buffer, ':') + 1;
            printf("Login successful. Role: %s\n", role);

            if (strcmp(role, "client") == 0) {
                while (1) {
                    printf("\nCommands: CREATE | VIEW | SEARCH | QUIT\n> ");
                    char command[BUFFER_SIZE];
                    scanf("%s", command);
                    to_upper(command);
                    send(sock, command, strlen(command), 0);

                    if (strcmp(command, "CREATE") == 0) {
                        Ticket ticket;
                        memset(&ticket, 0, sizeof(Ticket));

                        printf("Title: ");
                        getchar(); // consume newline
                        fgets(ticket.title, MAX_TITLE, stdin);
                        ticket.title[strcspn(ticket.title, "\n")] = 0;

                        printf("Description: ");
                        fgets(ticket.description, MAX_DESC, stdin);
                        ticket.description[strcspn(ticket.description, "\n")] = 0;

                        do {
                            printf("Priority (1=Low, 2=Med, 3=High): ");
                            scanf("%d", &ticket.priority);
                            getchar();
                            if (ticket.priority < 1 || ticket.priority > 3)
                                printf("Invalid priority. Please enter a value between 1 and 3.\n");
                        } while (ticket.priority < 1 || ticket.priority > 3);

                        strcpy(ticket.username, username);
                        time_t now = time(NULL);
                        strftime(ticket.date_created, MAX_DATE, "%Y-%m-%d", localtime(&now));

                        send(sock, (char*)&ticket, sizeof(Ticket), 0);
                        printf("Ticket sent!\n");
                    }
                    else if (strcmp(command, "VIEW") == 0) {
                        memset(buffer, 0, BUFFER_SIZE);
                        int n = recv(sock, buffer, BUFFER_SIZE - 1, 0);
                        if (n <= 0) {
                            printf("No response from server or connection closed.\n");
                        } else {
                            buffer[n] = '\0';
                            printf("Search Result:\n%s\n", buffer);
                        }
                    }
                    else if (strcmp(command, "SEARCH") == 0) {
                        char search_title[MAX_TITLE];
                        printf("Enter title to search: ");
                        getchar(); // consume newline
                        fgets(search_title, MAX_TITLE, stdin);
                        search_title[strcspn(search_title, "\n")] = 0;

                        send(sock, search_title, strlen(search_title), 0);

                        memset(buffer, 0, BUFFER_SIZE);
                        int n = recv(sock, buffer, BUFFER_SIZE - 1, 0);
                        if (n > 0) {
                            buffer[n] = '\0';
                            printf("Search Result:\n%s\n", buffer);
                        }
                    }
                    else if (strcmp(command, "QUIT") == 0) {
                        break;
                    } else {
                        printf("Unknown command.\n");
                    }
                }
            }
        } else {
            printf("Login failed: %s\n", buffer);
        }
    }

    close(sock);
    return 0;
}

