# The admin

The app adds an "Audit log" section to the Django admin with six pages: access logs,
users, sessions, IP addresses, paths and user agents. Each lookup page shows charts of the
browsers, systems, devices and routes behind it. Every value a visitor could have sent (a
user agent, a path, a form field) is escaped before it is shown.

## Who can do what

The pages use Django's normal model permissions for the `django_audit_log` app.

| To | A staff member needs |
|---|---|
| See a page | view permission on that model |
| Stop or restart logging a path or user agent ("Stop logging the selected rows", or the button on its page) | change permission on that model |
| Delete the access logs behind a user, session, IP, path or user agent ("Delete its logs") | delete permission on access logs |
| Delete an IP or session row | delete permission on that model |

Every action and button checks its permission, so a view-only account sees no delete or
exclude controls. Deleting always goes through a page that says how many rows will go.

Users, paths and user agents cannot be deleted from the admin. Delete their logs, then let
`purge_audit_log` remove rows no log uses (see [what-is-stored.md](what-is-stored.md)). An
IP or session row can be deleted; its requests stay, with that column emptied.

Stopping logging for a path or user agent takes effect at once in the process that made
the change, and within 60 seconds in every other process.

## On large tables

- List pages count at most 10,000 rows; beyond that they say "10000+" rather than run a
  full count.
- The request-count columns on the lookup pages are capped the same way and cannot be
  sorted.
