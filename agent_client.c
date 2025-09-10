#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>             
#include <sys/socket.h>         
#include <arpa/inet.h>          
#include <netinet/in.h>         
#include <ctype.h>              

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
    fgets(username, sizeof(username), stdin);
    username[strcspn(username, "\n")] = 0;

    printf("Password: ");
    fgets(password, sizeof(password), stdin);
    password[strcspn(password, "\n")] = 0;

    sprintf(buffer, "%s:%s", username, password);
    send(sock, buffer, strlen(buffer), 0);

    memset(buffer, 0, BUFFER_SIZE);
    int valread = recv(sock, buffer, BUFFER_SIZE, 0);
    if (valread > 0) {
        buffer[valread] = '\0';

        if (strncmp(buffer, "OK:agent", 8) == 0) {
            printf("Login successful as AGENT.\n");

            while (1) {
                printf("\nCommands:\n");
                printf("  LIST\n");
                printf("  ASSIGN <id> <agent_name>\n");
                printf("  UPDATE <id> <status>\n");
                printf("  DELETE <id>\n");
                printf("  QUIT\n> ");

                char command[BUFFER_SIZE];
                fgets(command, sizeof(command), stdin);
                command[strcspn(command, "\n")] = 0;
                char temp_cmd[BUFFER_SIZE];
                strncpy(temp_cmd, command, BUFFER_SIZE);
                to_upper(temp_cmd);

                send(sock, temp_cmd, strlen(temp_cmd), 0);

                memset(buffer, 0, BUFFER_SIZE);
                int n = recv(sock, buffer, BUFFER_SIZE - 1, 0);
                if (n > 0) {
                    buffer[n] = '\0';
                    printf("\n%s\n", buffer);
                }

                if (strncmp(temp_cmd, "QUIT", 4) == 0) {
                    break;
                }
            }
        } else {
            printf("Login failed or unauthorized: %s\n", buffer);
        }
    }

    close(sock);
    return 0;
}

