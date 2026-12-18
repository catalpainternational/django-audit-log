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
| `path`, `referrer`, `response_url` | The raw path, the `Referer` header's path, and where a redirect sent the client. Query strings are dropped here (the request's own query string is in `data`). | Can be (ids, tokens in paths) | Off unless `AUDIT_LOG_STORE_PATH` |
| `user` | The signed-in user, or empty for anonymous requests. A session Django would not accept (the user was deactivated, changed their password, or signed in through a backend no longer in `AUTHENTICATION_BACKENDS`) is recorded as anonymous, as Django served it. | Yes | |
| `session_key` | A keyed hash (HMAC with `SECRET_KEY`) of the session key, never the key. It groups one session's requests; it cannot be used to sign in. Empty when the cookie names no session the site has, such as a made-up one. | Pseudonymous | |
| `ip` | The client IP. | Yes | `AUDIT_LOG_STORE_IP = False` |
| `user_agent` | The browser's user agent and what it was parsed into. | Can identify a device | |
| `data` | GET (query string) fields, and POST fields from a form post, with passwords, tokens, codes, keys and similar replaced by `[scrubbed]`. A multipart (upload) form is kept only if the view itself read it. JSON bodies and files are never stored. Each name and value is cut to 2,048 characters, at most 100 fields and 100 values per field are kept, and the query string and the form post each keep at most 16,384 characters of names and values; `[fields left out]` counts the fields dropped. Scrubbing goes by field name only, so check your own query strings: names such as `sig`, `signature`, `cvc`, `uid`, `email` or a `next=` holding a reset link are stored as sent unless you add them to `AUDIT_LOG_SCRUB_PATTERNS` or turn `AUDIT_LOG_STORE_DATA` off. | Can be | `AUDIT_LOG_STORE_DATA = False` |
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
purge command on a schedule, for example nightly:

```bash
python manage.py purge_audit_log --days 180          # add --dry-run to count first
python manage.py erase_audit_log_user 42 [43 ...]    # one person's whole log
```

`purge_audit_log` deletes access logs older than `--days`, then the users, sessions, IPs,
user agents and paths no log uses any more (paths and user agents staff marked "exclude"
are kept). `erase_audit_log_user` deletes the user's rows and then the same unused lookup
rows. Both work in batches (`--batch-size`, default in `--help`).

IP and session rows can also be deleted from the admin; their requests stay, with that
column emptied.

Limits to know:

- Both commands delete with plain SQL in batches, for speed, so Django's delete signals do
  not fire. If one of your own models has a foreign key to an audit log table, the purge
  fails rather than deleting your rows; point such keys at `LogUser.user_pk` by value instead.
- A request logged while a purge runs can lose its row, and on Postgres a write that
  commits mid-batch can stop the purge with an `IntegrityError`. Run it again; it carries on.
- Erasing a user leaves anonymous requests from the same device or IP (before sign-in, or
  after sign-out). Deactivate the account first so no new rows arrive.

## Device types

The parser is ua-parser, with `AUDIT_LOG_APP_USER_AGENTS` checked first. Known misses:
Fire TV and Quest headsets show as tablets, Tizen TVs as mobiles, and an Android app whose
user agent has neither `Mobile` nor `Dalvik` as a tablet; add such apps to
`AUDIT_LOG_APP_USER_AGENTS`. After upgrading ua-parser, run
`python manage.py reimport_user_agents` to re-parse the stored user agents.
