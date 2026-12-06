# MAGI 6.6.0 — Login & Identity Management
Base: MAGI 6.5.0 R2.1. No changes to assets, Campaign, Runner or Atomic execution packages.

## Deployment
Back up PostgreSQL and current application. Rebuild backend image using the existing deployment procedure. No new Alembic migration: realms use existing app_settings JSON storage and local users use existing auth_local_users. Existing VERSION marker retained for compatibility; release is identified here and on login.

## Authentication
Local is default, no LDAP fallback. AD requires explicit selection and authorization. Existing primary AD is initially exposed for compatibility; its unqualified group rules are retained only for that domain. Additional domains require qualified group rules (domain\group) or UPN user rules. Configure under Settings > Users. New domains are disabled by default. Existing primary LDAP without TLS is retained for compatibility; disable plain LDAP and configure trusted LDAPS for production. LDAPS validates certificates; install trusted CA in container. HTTPS cookies are Secure automatically when request scheme is HTTPS; set AUTH_COOKIE_SECURE=true behind TLS reverse proxy. AD bootstrap admin bypass disabled for realm login; authorize users/groups with local admin first. Use short username or matching UPN (not NETBIOS\user). No real asset data is exposed in the login illustration.

## Validation checklist
- Local correct/incorrect password, AD unreachable, mandatory password change.
- Existing and additional AD realms, invalid/disabled realm, same username/group in two domains, unauthorized AD user, LDAPS trusted/untrusted cert.
- Local user creation, temporary password, role, disable; admin protection. Existing JWT sessions are not immediately revoked by role changes; logout/expiry required.
- Non-admin denied access to admin endpoints; public options expose only names and accent.
- Verify HTTP lab and HTTPS proxy cookie behavior, licensing, responsive layout and custom accent.
- Full runtime tests require PostgreSQL, LDAP, valid license and deployment environment. Syntax checks only in packaging environment. Distributed rate limiting and full session revocation remain hardening tasks.
