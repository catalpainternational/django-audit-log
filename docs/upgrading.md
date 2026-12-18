# Upgrading from 0.0.x to 1.0

1.0 is a rewrite. Its tables are new, and it starts with a fresh migration `0001`, so the
old log rows are not carried over. Export them first if you need them.

## Steps

1. Python 3.13 or newer and Django 5.2 or 6.x.
2. Export anything you want to keep from the `django_audit_log_*` tables.
3. With 0.0.x still installed, remove the app's tables and its migration history:

   ```bash
   python manage.py migrate django_audit_log zero
   ```

   If that fails (for example, a database that ran the unreleased 0.0.8a3 migration
   0010), drop the `django_audit_log_*` tables by hand and delete the app's rows from
   `django_migrations`.
4. Install 1.0 and migrate:

   ```bash
   pip install "catalpa-django-audit-log>=1.0,<2"
   python manage.py migrate django_audit_log
   ```

5. Change settings and imports as below.

## Settings

| 0.0.x | 1.0 |
|---|---|
| `AUDIT_LOG_EXCLUDED_IPS` defaulted to `["127.0.0.1"]` | Defaults to `[]`. Use `AUDIT_LOG_ENABLED = False` in test and development settings instead. |
| `AUDIT_LOG_EXCLUDED_URLS` skipped a match only on status 200, and the sampling step then skipped it anyway | Skips a match when the status is in `AUDIT_LOG_EXCLUDED_URL_STATUSES` (default 200 and 304), and logs it otherwise. |
| `X-Forwarded-For` was trusted as sent by the client | Ignored unless `AUDIT_LOG_TRUSTED_PROXY_COUNT` says how many proxies are in front. Set it if you are behind a load balancer. |
| Only a field called `password` was removed from stored form data | Any field matching `AUDIT_LOG_SCRUB_PATTERNS` is replaced. |
| The raw path was always stored | The route pattern is stored; set `AUDIT_LOG_STORE_PATH = True` for raw paths too. |
| Built-in Eskola app user agents | Set `AUDIT_LOG_APP_USER_AGENTS` (an example is in settings.md). |

New: `AUDIT_LOG_ENABLED`, `AUDIT_LOG_STORE_IP`, `AUDIT_LOG_STORE_DATA`,
`AUDIT_LOG_STORE_USERNAME`, `AUDIT_LOG_HEADERS`, and the three pluggable parts. All are in
[settings.md](settings.md).

## Data

- Anonymous requests have no user, rather than a user with id 0.
- Sessions are stored as a keyed hash, so changing `SECRET_KEY` starts new session groups.
- Device types are lower case: `desktop`, `mobile`, `tablet`, `bot`, `unknown`. 0.0.x
  recorded every desktop as `Mobile`. The 1.0 tables start empty, so there is nothing to
  re-parse; `reimport_user_agents` is for later ua-parser upgrades.
- The sampling flags `in_always_log_urls` and `in_sample_urls` are gone; `sample_rate` stays.
