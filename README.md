# Helpdesk Ticketing System (C, Sockets)

> Original project: ProgettoSO — July 2025 by Abu Ghanima & Ciampelli  
> This repo contains a simple helpdesk **server** and two clients (**user** and **agent**) that communicate over TCP sockets.

## Features
- Create, list, view, update, assign, and delete tickets stored in `tickets.txt`
- Role-based login: `client`, `agent`, `admin` from `users.txt`
- NEW: **User registration** (server-side) via `REGISTER <username> <password> <role>`

## Layout
```
server.c          # TCP server; handles commands
client.c          # client for end users
agent_client.c    # client for agents
ticket.h          # ticket data structures/utilities
users.txt         # username:password:role
tickets.txt       # plain-text store of tickets
auth.c / auth.h   # NEW: user registry helpers (load/register)
```
## Build
Minimal (no Makefile):
```bash
gcc server.c auth.c -o server
gcc client.c -o client
gcc agent_client.c -o agent
```
> If you include headers: `#include "auth.h"` in `server.c` and link `auth.c`.

## Register Command (new)
Add these snippets:
- Server: see `REGISTER_SERVER_SNIPPET.txt` (paste into the server command loop and include `#include "auth.h"`).
- Client: optional helper `do_register(...)` in `REGISTER_CLIENT_SNIPPET.txt` and add a menu entry before login.

Protocol:
```
REGISTER <username> <password> <role>\n
→ OK Registered.
→ ERR <reason>
```
Roles allowed: `client`, `agent`, `admin`.

## Security Notes
- Passwords are stored in **plaintext** for simplicity (same as legacy `users.txt`). For production, use a hash (e.g., SHA-256/Argon2).
- Server performs basic validation and duplicate checks before appending to `users.txt`.

## How to Run (example)
1. Start server: `./server`
2. From another terminal: `./client` or `./agent`
3. To register: select "Register" in client (if added) or manually send the command.

## Repo naming suggestion
- **Name:** `helpdesk-ticketing-c`
- **Description:** "C socket-based helpdesk ticketing system with roles (client/agent/admin) and plaintext file storage. Includes registration."
- **Topics:** `c`, `sockets`, `tcp`, `client-server`, `helpdesk`, `tickets`, `university-project`

## What not to commit
- No need to ZIP. Commit the raw files so Git can track changes.
- Keep `tickets.txt` and `users.txt` with demo content, or add them to `.gitignore` if you prefer blank files in your repo.