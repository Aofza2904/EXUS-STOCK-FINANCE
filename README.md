# NEXUS STOCK & FINANCE

Thai-language inventory and finance management starter with a separated staff back office and member portal.

## Portals and access control
- `/`: public landing page with separate entry points.
- `/staff`: staff back-office login for owner, admin, and staff roles only.
- `/member`: member login and public registration. Public registration always creates the `member` role; it never accepts a privileged role.
- Only the owner can provision or deactivate admin/staff accounts through the protected admin API.
- Staff sessions are server-side in PostgreSQL; passwords are hashed with bcrypt; login endpoints are rate limited; security headers and an audit log are included.

## Current features
- Dashboard summary API for stock value, income, and expenses.
- Product/SKU creation and listing.
- Income and expense transaction records.
- Owner-only staff account management.
- PostgreSQL schema and Render Blueprint configuration.

## Run locally
1. Install Node.js 20 or newer.
2. Copy `.env.example` to `.env` and set a PostgreSQL `DATABASE_URL`, a random `SESSION_SECRET` of at least 32 characters, and the initial `ADMIN_EMAIL` / `ADMIN_PASSWORD`.
3. Run `npm install`, then `npm start`.
4. Open `/`, `/staff`, or `/member`.

## Important limitations
- This is an early implementation, not yet production-ready accounting software.
- The staff interface currently includes initial product and finance entry workflows; stock movement history, purchase/sales documents, complete accounting journal and reports are still to be built.
- The member portal currently supports registration and sign-in only; it does not grant any access to back-office APIs.
- No multi-tenant business separation, password reset, MFA, invitation email flow, granular permission matrix, CSRF token workflow, or automated test suite is implemented yet.
- A Render Blueprint was created, but its first plan could not proceed because the Render workspace requires payment information. No database or web service has been provisioned and no deployment has occurred.
- Configure secrets only in the hosting provider's environment settings. Never commit real credentials.
