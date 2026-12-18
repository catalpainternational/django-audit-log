# Settings

Every setting is optional and starts with `AUDIT_LOG_`. They are read once, the first time
the log needs them, and a wrong type stops with `ImproperlyConfigured` naming the setting.

## Turning it on and off

| Setting | Default | What it does |
|---|---|---|
| `AUDIT_LOG_ENABLED` | `True` | `False` logs nothing, without removing the middleware. Useful in test settings, where a write per request adds queries to query-count assertions. |

## Which requests are logged

The decision needs no database query per request. The exclusion tick boxes staff set in
the admin are read once a minute per process (two queries) and cached.

| Setting | Default | What it does |
|---|---|---|
| `AUDIT_LOG_EXCLUDED_IPS` | `[]` | Client IPs never logged. The client IP is worked out as described under `AUDIT_LOG_TRUSTED_PROXY_COUNT`, so a client cannot claim an excluded IP. |
| `AUDIT_LOG_EXCLUDED_URLS` | `[]` | Regular expressions matched against the path. A match is skipped only when the response status is in `AUDIT_LOG_EXCLUDED_URL_STATUSES`. |
| `AUDIT_LOG_EXCLUDED_URL_STATUSES` | `[200, 304]` | With the default, `r"^/healthz$"` skips healthy checks but logs a failing one. An empty list skips a match whatever the status. |
| `AUDIT_LOG_EXCLUDE_BOTS` | `False` | Skip requests whose user agent the parser marks as a bot. The user agent is whatever the client sends, so any client can opt out by claiming to be a bot; use it to cut noise, not as a control. |
| `AUDIT_LOG_SAMPLE_RATE` | `1.0` | The share of eligible requests logged, from 0 to 1. Each row keeps the rate it was logged at, so counts can be scaled back up. |
| `AUDIT_LOG_ALWAYS_LOG_URLS` | `[]` | Regular expressions for paths logged every time, whatever the sample rate. |
| `AUDIT_LOG_SAMPLE_URLS` | `[]` | When set, only paths matching these (or `AUDIT_LOG_ALWAYS_LOG_URLS`) are logged, at the sample rate. When neither list is set, every path is sampled. |

Staff can also exclude a single path or user agent from the admin (the "exclude" tick box
on each). An excluded user agent is a string the client chooses, so a client that copies it
is not logged either.

## What is stored

See [what-is-stored.md](what-is-stored.md) for every column.

| Setting | Default | What it does |
|---|---|---|
| `AUDIT_LOG_STORE_IP` | `True` | Store the client IP. Set `False` to keep no IPs. |
| `AUDIT_LOG_TRUSTED_PROXY_COUNT` | `0` | How many proxies (load balancer, nginx) sit in front of the site. `0`: the client is `REMOTE_ADDR` and `X-Forwarded-For` is ignored. `N`: the client is the Nth address from the right of `X-Forwarded-For`, the one your own proxy added, which a client cannot forge as long as the site can only be reached through those proxies. If clients can reach the app server directly, they choose their own `X-Forwarded-For`, and with it the stored IP and any `AUDIT_LOG_EXCLUDED_IPS` match. |
| `AUDIT_LOG_STORE_PATH` | `False` | Also store the raw path, the referrer and the redirect target. The route pattern (`/api/items/<int:pk>/`) is always stored; raw paths can carry tokens and add a row per record id. |
| `AUDIT_LOG_STORE_DATA` | `True` | Store GET and POST fields (not JSON bodies or files). Fields named in `AUDIT_LOG_SCRUB_PATTERNS` are replaced. |
| `AUDIT_LOG_SCRUB_PATTERNS` | `["pass", "token", "otp", "secret", "code", "key", "csrf", "auth"]` | A field whose name contains any of these (case ignored) is stored as `[scrubbed]`. Setting it replaces the list, so include the defaults you want to keep. |
| `AUDIT_LOG_STORE_USERNAME` | `True` | Store the username next to the user's id. The id alone matches the id a site sends to Sentry. |
| `AUDIT_LOG_HEADERS` | `[]` | Request headers to keep, by name, such as `["X-App-Version"]`. |

## Pluggable parts

Each is a dotted path to a class built once with no arguments. The interfaces are in
`django_audit_log.protocols`.

| Setting | Default | What it does |
|---|---|---|
| `AUDIT_LOG_RULES` | `"django_audit_log.rules.SettingsRules"` | Decides whether a request is logged (`RequestRules`). |
| `AUDIT_LOG_WRITER` | `"django_audit_log.writer.DatabaseWriter"` | Stores each request's record (`LogWriter`). |
| `AUDIT_LOG_USER_AGENT_PARSER` | `"django_audit_log.user_agent.UaParser"` | Turns a user agent into browser, OS and device (`UserAgentParser`). |
| `AUDIT_LOG_APP_USER_AGENTS` | `[]` | Clients the parser cannot know, such as your own app, checked first. Each is a dict: `{"name": "Eskola APK", "pattern": r"tl\.eskola\.eskola_app(?:\.playstore)?-(\d+\.\d+\.\d+)", "device_type": "mobile"}`. A group named `version` is the version (otherwise the first group, if any), and a group named `model` is the device model. `device_type` is `desktop`, `mobile`, `tablet`, `bot` or `unknown`; anything else stops at startup. |
