# django-audit-log

Logs who used a Django site, when, and from which browser, system and device. Each request
becomes one row pointing at shared tables of users, sessions, routes and user agents, and
the admin charts them. User agents are parsed once (with ua-parser) and can be re-parsed
later.

It is built for questions like "which phones and browser versions do our users have?" and
"what did user 42 do last week?", with the user id matching the one a site sends to Sentry.

Python 3.13+, Django 5.2 or 6.x, any database Django supports (tested on SQLite and
PostgreSQL).

## Install

```bash
pip install catalpa-django-audit-log
```

```python
INSTALLED_APPS = [
    # ...
    "django_audit_log",
]

MIDDLEWARE = [
    "django_audit_log.middleware.AuditLogMiddleware",  # first, above everything else
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    # ...
]
```

```bash
python manage.py migrate django_audit_log
```

The middleware goes first so it sees the response the client really gets (a redirect
added by `CommonMiddleware`, a 304 from `ConditionalGetMiddleware`). It still reads the
user and session, because those are set on the request by the time the response comes
back through it.

Logging never breaks a request: if writing the log fails, the error is logged under
`django_audit_log` and the response goes out unchanged.

## Choose what is stored

By default it stores the IP, the route pattern (not the raw path), scrubbed form fields, a
keyed hash of the session key and the username. A site that wants less sets, for example:

```python
AUDIT_LOG_STORE_IP = False
AUDIT_LOG_STORE_DATA = False
AUDIT_LOG_STORE_USERNAME = False
AUDIT_LOG_TRUSTED_PROXY_COUNT = 1  # behind one load balancer
AUDIT_LOG_EXCLUDED_URLS = [r"^/healthz$"]
```

In test settings, `AUDIT_LOG_ENABLED = False` keeps the log out of query counts.

- [docs/settings.md](docs/settings.md): every setting and its default.
- [docs/what-is-stored.md](docs/what-is-stored.md): every column, and deleting old logs.
- [docs/admin.md](docs/admin.md): the admin pages and their permissions.
- [docs/upgrading.md](docs/upgrading.md): from 0.0.x to 1.0.

## Keep it small

Nothing is deleted automatically. Run the purge on a schedule, with the number of days your
site promises its users:

```bash
python manage.py purge_audit_log --days 180
python manage.py erase_audit_log_user 42        # one person's whole log
python manage.py reimport_user_agents           # after upgrading ua-parser
```

## Developing

See [AGENTS.md](AGENTS.md). `just ci` runs everything CI runs.
