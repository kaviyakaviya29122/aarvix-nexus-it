# AARVIX NEXUS (IT company edition)

Task assignment for your team: admins create tasks, workers accept and finish them.

## What changed from v2
- Task types are now IT work: bug fix, feature, code review, QA, deployment, DevOps, server maintenance, database, security patch, incident, tech support, UI/UX, documentation, requirement analysis, research, other.
- **Import workers**: paste names, get WRK IDs and temporary passwords (Super Admin > People > Import workers). Good for the first 75 people and for new joiners later.
- **Edit skills**: change what each worker can receive and how many tasks they can hold (People > Edit skills).
- **Comments** on every task, for admins and the assigned worker.
- Ticket ID is optional now (you only need it to stop the same ticket being added twice).
- **HTTPS** through Caddy, **daily database backup**, **sign-in rate limit** (10 tries per minute per device).
- No passwords or backups are inside this package. `make-env.ps1` creates fresh secrets.

## Start (Windows server PC)

The server PC must stay switched on during work hours and have a **fixed IP address** (ask your router admin to reserve one, example 10.20.83.100). Docker Desktop should start with Windows.

1. Extract this folder, for example to `C:\Users\kaviy\aarvix-nexus-it`.
2. Open a Command Prompt in that folder (type `cmd` in the address bar) and run:
   ```
   powershell -ExecutionPolicy Bypass -File make-env.ps1 -Email you@company.com -HostName 10.20.83.100
   ```
   Write down the super admin password it prints. It is shown only once.
3. Start everything:
   ```
   docker compose up -d --build
   docker compose ps
   ```
   The first build takes some minutes. All services should say running or healthy.
4. Open `https://10.20.83.100` in a browser and sign in as Super Admin.
5. **Trust the HTTPS certificate** (once per computer, otherwise the browser shows a warning):
   ```
   docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt nexus-root.crt
   ```
   On each PC: double-click `nexus-root.crt` > Install Certificate > Local Machine > "Trusted Root Certification Authorities". For 75 PCs your IT admin can push it by Group Policy. Without it the site still works over an encrypted connection after clicking "Advanced > Continue".
6. **People > Import workers**: paste the names, tick the skills, create. Download the CSV and give each person only their own temporary password. They must set a new password at first sign-in.
7. **People > Add person** for Task Admins, Manager Admins and Security Admins (needs an email).
8. **People > Edit skills** for workers who need different skills.

## Backups
A backup is written every 24 hours to the `backups` folder (the last 14 days are kept). Copy that folder to another computer or drive every week, because a backup on the same PC does not help if the PC dies.

Restore on a fresh database:
```
gunzip -c backups\nexus-YYYY-MM-DD_HHMM.sql.gz | docker compose exec -T postgres psql -U nexus nexus
```
(on Windows without gunzip, use 7-Zip to unpack the .gz first, then `type file.sql | docker compose exec -T postgres psql -U nexus nexus`)

## Update later
Replace the code files, then `docker compose up -d --build`. Your data stays (never use `docker compose down -v`, it deletes the database).

## Known limits
- Worker IDs go up to WRK-999.
- Single server: if that PC is off, nobody can use Nexus.
- Not yet: file attachments, email/WhatsApp notifications, reports/CSV export, projects and teams.
- This version was written but not compiled or run in the build environment (no Go packages could be downloaded there). Expect to fix a few compile errors on the first `docker compose up --build`, and test with 3-5 people before everyone starts.
