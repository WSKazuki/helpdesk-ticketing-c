#ifndef TICKET_H
#define TICKET_H

#define MAX_TITLE 100
#define MAX_DESC 500
#define MAX_DATE 20
#define MAX_USER 50

// Status codes
#define OPEN 0
#define IN_PROGRESS 1
#define CLOSED 2

typedef struct {
    int id;
    char username[MAX_USER];
    char title[MAX_TITLE];
    char description[MAX_DESC];
    int priority;
    int status;
    char assigned_agent[MAX_USER];
    char date_created[MAX_DATE];
} Ticket;

static inline const char* get_status_label(int status) {
    switch (status) {
        case OPEN: return "Open";
        case IN_PROGRESS: return "In Progress";
        case CLOSED: return "Closed";
        default: return "Unknown";
    }
}

#endif
