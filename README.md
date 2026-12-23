# Event budget

Mobile web app for planning and tracking event budgets.

- `public/`: the website. Vercel serves this folder, with no build step.
- `public/config.js`: the API address. While empty, the app saves on each phone only, with no login.
- `cloudflare/schema.sql`: tables for the Cloudflare D1 database.
- `cloudflare/worker.js`: the API that checks logins and roles, and reads and writes the database. It needs a D1 binding `DB`, a secret `PEPPER` and a secret `SETUP_HASH`.

Pushing to `main` updates the live website. The Cloudflare parts are deployed separately.
