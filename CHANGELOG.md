# Changelog

## 1.0.0 (unreleased)

A rewrite. Upgrading from 0.0.x starts the audit log tables over; see docs/upgrading.md.

- Python 3.13 or newer, Django 5.2 or 6.x.
- One fresh migration (0001). The lookup tables now hold unique values.
- Session keys are stored as an HMAC, never as the key.
- Settings are read once (`django_audit_log.conf`); `AUDIT_LOG_ENABLED` turns logging off.
