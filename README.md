# Event budget

Mobile web app for planning and tracking event budgets.

- `public/`: the website. Vercel serves this folder, with no build step.
- `public/config.js`: the Supabase address and publishable key. While empty, the app saves on each phone only, with no login. Never put a secret key here.
- `supabase/001_event_budget.sql`: tables, roles and login functions. Run it once on the database.

Pushing to `main` updates the live site.
