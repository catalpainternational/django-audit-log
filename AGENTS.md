# Working on django-audit-log

## Commands

- `just ci`: ruff, formatting, `ty check`, the tests on Python 3.13 and 3.14 with Django
  5.2 and 6.x, and the package build. Run it before every push.
- `just test`: the tests on SQLite. `just test-pg <container-name> <port>`: on Postgres in
  a container, stopped afterwards.
- `just makemigrations`: after changing `models.py`. 1.0.0b1 is installed on staging sites,
  so `0001` is fixed: a change to the tables is a new migration, `0002` onwards.
- Releasing: set `version` in pyproject.toml and the CHANGELOG heading, merge, tag `v<version>`
  on main, and publish a GitHub release for the tag (mark betas as pre-releases).
  `.github/workflows/release.yml` then uploads it to PyPI; no token is kept anywhere.

## Layout

- `conf.py`: every `AUDIT_LOG_*` setting, read once by `get_settings()`, and the cached
  pluggable parts (`get_rules()`, `get_writer()`, `get_user_agent_parser()`). Add a setting
  there, never `getattr(settings, ...)` elsewhere.
- `models.py`: the tables. Lookup values are unique; use `get_or_create` (or `LogPath.get_for`).
- `protocols.py`: `RequestRules`, `LogWriter`, `UserAgentParser`, and the plain data passed
  between them (`Decision`, `RequestRecord`, `ParsedUserAgent`).
- `rules.py`, `request_info.py`, `writer.py`, `middleware.py`: deciding and writing.
- `user_agent.py`, `management/commands/`: parsing, re-parsing and retention.
- `admin/`: the admin pages.
- `tests/`: pytest-django, settings in `tests/settings.py`. An async test that touches the
  database needs `@pytest.mark.django_db(transaction=True)`: the async ORM writes outside the
  test's rolled-back transaction, so without it the rows leak into later tests.

## Rules

- Logging never breaks a request: anything the log raises is caught and logged, and the
  response goes out unchanged.
- No per-request database query before the decision to log.
- Every piece of stored text shown in the admin goes through `format_html` or the template
  engine; never `mark_safe` on an f-string.
- Every admin action declares `allowed_permissions`.
- A new test must fail when the check it covers is removed: break the code, run the one
  test, restore from a copy.
- No `print()`; use `logging` or a management command's `self.stdout`.
