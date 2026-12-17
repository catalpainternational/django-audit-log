"""The audit log's admin pages. Importing this package registers them with the default site.

- ``base``: what every page shares (read-only, capped counts, buttons, permission checks);
- ``charts``: counts into bar charts and tables, drawn by templates;
- one module per table.
"""

from django_audit_log.admin import access_log, ip, path, session, user, user_agent

__all__ = ["access_log", "ip", "path", "session", "user", "user_agent"]
