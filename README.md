# NEXUS STOCK & FINANCE

Starter web application for inventory, income, expenses, and a basic cash journal.

## Current starter version
- Responsive Thai-language dashboard
- Product/SKU list with opening quantities, unit cost, low-stock threshold
- Manual stock receive/issue adjustment
- Income and expense entries
- Basic cash-in/cash-out journal view
- CSV exports for products, income, expenses, and journal

## Run locally
Open `index.html` in a modern browser, or serve this folder with any static web server.

## Important data and accounting notes
- This starter stores data in the current browser using localStorage. It is a prototype and does not synchronize across devices or users.
- Clearing browser data can remove the saved demo data. Export CSV backups regularly.
- The journal is a simple cash movement view, not a full double-entry general ledger.
- It does not yet implement tax invoices, VAT filing, bank reconciliation, receivables/payables, user roles, audit logs, or a production database.
- Before using for real business accounting, add a secured backend/database and have accounting workflows reviewed by a qualified accountant.

## Next implementation milestones
1. Backend API and persistent database (PostgreSQL).
2. Authentication, roles, and audit history.
3. Purchase orders, sales documents, stock movements, and costing.
4. Double-entry accounting, chart of accounts, trial balance, and financial statements.
5. Automated tests, backups, and production deployment configuration.
