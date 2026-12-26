# SmartPharma Pro: development foundation (NO EXPRESS)

Uses HTML/CSS/vanilla JavaScript, Node.js built-in HTTP, and MySQL (`mysql2` driver only).

## Setup on Windows / VS Code
1. Install Node.js 20+ and MySQL Server. Open this folder in VS Code.
2. In MySQL Workbench, open `schema.sql` and execute the entire script.
3. Copy `.env.example` to `.env`; enter database credentials and change ADMIN_EMAIL and ADMIN_PASSWORD to your own (12+ characters).
4. In VS Code terminal, from the **smartpharma-pro** directory, run `npm install` then `npm start` (in PowerShell with script restrictions use `npm.cmd install` and `npm.cmd start`).
5. Open `http://localhost:3000`. Sign in using the credentials in `.env`.

## Current scope
Implemented backend endpoints and simple forms for medicines, batches, patients, suppliers, purchase orders, receiving, POS sales, cash/bank payments, Daraja STK initiation/callback, prescriptions, timed reminders, outgoing SMS/email, patient progress entries, payroll drafts, expenses, stock suggestions, top sellers, dashboards. For order items and sale items enter JSON arrays in the form. Other workflows require API calls and/or richer interfaces.

## Communications
- SMS: configure `AT_USERNAME`, `AT_API_KEY`, `AT_SANDBOX`; requires real Africa's Talking account and sender capability.
- Email: configure SMTP host/port/user/password/from. Ports **465 TLS** and **587 STARTTLS** have SMTP submission implementations, but are not integration-tested with a live provider. Outgoing emails are logged. Incoming SMS/email replies are **not implemented**. Nurse progress is entered manually in the UI.
- Reminders are created by an authorized clinician from prescription start time, interval (hours), and dose count. The server checks every minute while running. Consent flags must be set before sending. Never invent dosage schedules; enter only clinician-approved instructions. Failed sends are logged but currently not automatically retried.

## Payments
- STK: configure Daraja credentials and a publicly reachable HTTPS `MPESA_CALLBACK_URL`. Set `MPESA_CALLBACK_URL=https://example.com/api/mpesa/callback` without query parameters and set a long random `MPESA_CALLBACK_TOKEN`. The server appends the token automatically. Test with sandbox credentials first.
- An accepted STK request is **pending**, not paid. Successful callback with matching amount and receipt verifies payment and decrements stock transactionally.
- Cash marks payments verified; bank payments stay pending until an accountant manually verifies them against the bank statement.
- Production needs authenticated/reconciled callbacks, STK status polling, rate limits, idempotency keys for initiation, partial-payment handling, comprehensive refund flows, and security review.

## Important limitations: NOT production ready
This is a substantial **development starter**, not a complete certified pharmacy system. No real integrations can be tested without credentials and a reachable deployment. No incoming patient replies, appointment management, branch management, statutory payroll engine, PDF reports, eTIMS, controlled-drug register, full stock reservation, complete prescription verification, or patient self-service portal. Audit coverage is partial. No automated integration tests are supplied. Do not enter real patient data or accept real payments until professional security, privacy, clinical, and payment reviews are completed.

## Known cautions
- Prescription record creation is not a substitute for prescriber authorization; the checkbox is only an acknowledgement.
- Current restock formula uses a simple 7-day demand estimate, not seasonal forecasting.
- The UI is an administrative foundation, not a complete workflow for all endpoints.
- Server must remain running for reminders. Use a durable job queue before production.
