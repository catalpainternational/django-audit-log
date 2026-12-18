# Changelog

## 1.0.0b1 (18 December 2026)

A rewrite. Upgrading from 0.0.x starts the audit log tables over; see docs/upgrading.md.

- Python 3.13 or newer, Django 5.2 or 6.x.
- One fresh migration (0001). The lookup tables now hold unique values.
- Session keys are stored as an HMAC, never as the key.
- Settings are read once (`django_audit_log.conf`); `AUDIT_LOG_ENABLED` turns logging off.
- Browsers and devices are named by ua-parser; desktops are no longer recorded as phones.
  App user agents (such as Eskola's) move to `AUDIT_LOG_APP_USER_AGENTS`.
- New commands: `purge_audit_log --days N`, `erase_audit_log_user`, `reimport_user_agents`.
- The admin escapes everything a visitor sent, checks permission on every action and
  button, confirms before deleting, and caps its counts on large tables.
- No IP is excluded by default; `X-Forwarded-For` is trusted only through
  `AUDIT_LOG_TRUSTED_PROXY_COUNT`; `AUDIT_LOG_STORE_IP`, `AUDIT_LOG_STORE_PATH`,
  `AUDIT_LOG_STORE_DATA`, `AUDIT_LOG_STORE_USERNAME` and `AUDIT_LOG_HEADERS` choose what is kept.
- Form fields matching `AUDIT_LOG_SCRUB_PATTERNS` (passwords, tokens, codes…) are scrubbed.
- The route pattern is stored instead of the raw path.
- A request's user is the one Django served it as: a deactivated user's or a stale
  session is logged as anonymous. What one request can store is capped.
- Removed: the 0.0.x migrations, `AccessLog.from_request`, `UserAgentUtil`,
  `migrate_user_agents`, and the sampling flags `in_always_log_urls` and `in_sample_urls`.
