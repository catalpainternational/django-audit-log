# What is stored

For whoever decides whether a site may install this, and what to tell its users.

Each logged request is one row in `django_audit_log_accesslog`. Repeated values (paths,
users, sessions, IPs, user agents) are stored once in their own table and pointed to.
Nothing is stored for requests the rules skip.

## Per request (`AccessLog`)

| Column | What | Personal? | Turned off by |
|---|---|---|---|
| `timestamp` | When the request arrived. | No | |
| `method`, `status_code` | `GET`, `POST`…, and the response status. | No | |
| `route` | The URL pattern that matched, such as `/api/items/<int:pk>/`, not the record id. | No | |
| `path`, `referrer`, `response_url` | The raw path, the `Referer` header's path, and where a redirect sent the client. Query strings are dropped. | Can be (ids, tokens in paths) | Off unless `AUDIT_LOG_STORE_PATH` |
| `user` | The signed-in user, or empty for anonymous requests. | Yes | |
| `session_key` | A keyed hash (HMAC with `SECRET_KEY`) of the session key, never the key. It groups one session's requests; it cannot be used to sign in. | Pseudonymous | |
| `ip` | The client IP. | Yes | `AUDIT_LOG_STORE_IP = False` |
| `user_agent` | The browser's user agent and what it was parsed into. | Can identify a device | |
| `data` | GET and POST fields, with passwords, tokens, codes, keys and similar replaced by `[scrubbed]`. JSON bodies and files are never stored. | Can be | `AUDIT_LOG_STORE_DATA = False` |
| `headers` | Only the headers named in `AUDIT_LOG_HEADERS`. | Depends | Empty by default |
| `sample_rate` | The chance this request had of being logged. | No | |

## Lookup tables

| Table | Holds |
|---|---|
| `LogUser` | `user_pk` (`str(user.pk)`, the id Sentry gets) and the username, unless `AUDIT_LOG_STORE_USERNAME = False`. Not a foreign key, so the log outlives a deleted user. |
| `LogSessionKey` | `key_hash` only. |
| `LogIpAddress` | `address`. |
| `LogPath` | A route or path, and whether staff excluded it from logging. |
| `LogUserAgent` | The user agent string; browser, OS and their versions; device type, brand and model; whether it is a bot; and whether staff excluded it. |

## Deleting

Nothing is deleted automatically. A site chooses how long to keep the log and runs the
purge command on a schedule (see the README). Erasing one person's log deletes their
`LogUser` row, which deletes their requests. IP and session rows can be deleted from the
admin; their requests stay, with that column emptied.
