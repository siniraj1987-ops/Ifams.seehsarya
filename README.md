# SAS IFAMS – Render deployment pilot

This is an **initial transactional pilot**, not a complete or security-accredited enterprise IFAMS. It includes all 15 module navigation/registers, persisted transactions, a management activity summary, user provisioning, role/cluster access, sequential approval routes, audit events, official SAS logo and mobile-responsive styling. Advanced workflows, real fleet KPI calculations, FMS/IVMS integration, attachment handling, financial reconciliation, full project-level RBAC, password-reset/MFA, ERP integration, comprehensive security testing and backup verification are *not implemented*.

## Deployment process

1. Create a **private** GitHub repository under an SAS-controlled account. Upload the project files, not the outer ZIP. **Never commit `.env` files, passwords or database contents.**
2. Connect this repo to Render through the account's Git credentials. In Render select **New → Blueprint**, point to `render.yaml`, inspect the plan and its cost/database-retention terms, and approve it.
3. Set `IFAMS_ADMIN_EMAIL` to the intended super-administrator email (e.g. `siniraj@seehsarya.com`). Set `IFAMS_ADMIN_PASSWORD` as a unique random password **at least 16 characters** using Render's secret environment variable UI. Don't post the password in ChatGPT. `SECRET_KEY` will be generated automatically.
4. The initial application startup creates database tables and the admin account if no admin exists. Verify `/health` and the HTTPS login page, then sign in. Replace/remove the bootstrap password environment variable after first successful setup (it is not used to reset an existing admin account).
5. Create additional test users and define approval thresholds/roles before submitting transactions. Test approval, rejection, audit logs, deactivation and cluster scopes.
6. Use **synthetic demonstration data only** until SAS IT security, role segregation, database backups, retention, logging, MFA/SSO, secret rotation, password reset and production UAT are signed off.
7. Before production, move to an appropriate paid managed PostgreSQL plan, configure backups and recoverability, implement dedicated SSO/MFA and more granular permissions, and connect the intended company domain/DNS.

**Render account requirement:** Render needs a remote Git repository; local ZIP uploads cannot be deployed through the available connector tools. Public hostname is assigned only when the web service is actually created.

## Development

Install dependencies with `pip install -r requirements.txt`. Set environment variables `IFAMS_ADMIN_EMAIL`, `IFAMS_ADMIN_PASSWORD` (16+ characters), and `SECRET_KEY` (32+ characters). Start with `python app.py`. Default development database uses SQLite. Never expose this development server publicly.

## Security notes

- Password hashing: Werkzeug's secure default hashing; session cookie HttpOnly, Secure under production HTTPS, SameSite Lax.
- Global CSRF protection on POST requests; login throttling (in-memory, single-process; use a shared Redis backend before production).
- Vendor transactions limited to own records in the Hire & Subcontractor module; site-specific users limited by cluster string; all-site internal roles have broader access and require an IT-reviewed RBAC matrix.
- No automatic self-approval; records without approval rules remain `Unrouted`.
- User-provided data is automatically HTML-escaped by Jinja templates; standard security response headers used.
- This package has **not been comprehensively penetration-tested** and should **not** be used with SAS corporate information before full review.
