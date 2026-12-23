# Architecture

How `oan_auth_service` fits together and why. Code docstrings are one to three lines; the
reasoning behind them lives here, grouped by subsystem. Rules for writing code in the
OpenAgriNet apps are in `DEVELOPMENT_BEST_PRACTICES.md`.

Contents: [Request pipeline](#request-pipeline) · [Routing](#routing) ·
[Authentication middleware](#authentication-middleware) · [Tokens and sessions](#tokens-and-sessions) ·
[Accounts and recovery](#accounts-and-recovery) · [Idempotency](#idempotency) ·
[Rate limiting](#rate-limiting) · [Hooks for consuming apps](#hooks-for-consuming-apps)

## Request pipeline

A request passes through these layers, outermost first:

```
@route(...)            registers the function on Frappe's URL map and with the middleware
@validate_request(S)   pydantic input validation; failures answer 400 VALIDATION_ERROR
@handle_api_errors     turns a result or an exception into the JSON envelope
@idempotent            optional; innermost, so an exception reaches the rollback above it
@api_doc(...)          OpenAPI metadata, and enforces `response_model`
```

- **Envelope.** Success is `{status, message, data, meta, pagination?, request_id?}`. An
  error is `{status: "error", message, code, details?, field_codes?}`.
- **Errors choose their own response**, the way Frappe's do: `http_status_code` sets the
  status, `error_code` names the failure for clients that branch on it, `details` is a
  `{field: message}` dict. Frappe's 417 for `ValidationError` is answered as 400. A 5xx
  without its own `error_code` never echoes its message, since it can carry SQL or paths.
- **Rollback.** An envelope is returned instead of the exception escaping, so Frappe would
  commit the request transaction. `handle_api_errors` rolls back first, before logging, so
  a failed multi-write endpoint leaves nothing behind and the log row survives.
- **Validation status is 400, not 422.** One code for "your input was rejected", set in
  two places: `validate_request` and the `PydanticValidationError` branch of
  `handle_api_errors`. Change both or neither; clients already branch on it.
- **`validate_request`** drops `cmd` (added by Frappe's RPC path) and uses
  `exclude_unset=True`, so a PATCH handler receives only the fields the client sent.
- **`api_doc(response_model=...)` is enforced, not just documentation.** A payload that
  does not match is a 500, and the model re-serialises the payload so undeclared fields
  (a password hash, a reset key) cannot leak. Place it below `@handle_api_errors`.
- **Special errors.** `PasswordChangeRequired` and `UserNotActive` answer 403, not 401: a
  401 reads as an expired session and sends the user to a global sign-out, when the right
  screen is "choose a new password" or "account disabled". Both are raised only after the
  password is verified, so they cannot be used to find which accounts exist.
  `ResponseValidationError` is always this service's fault: 500, details logged not echoed.
- **Input rules.** Emails are stripped and lowercased (DNS is case-insensitive, Frappe
  names Users `email.strip().lower()`, Postgres compares names case-sensitively). Phone
  numbers are E.164 through libphonenumber; `assemble_phone_number` joins a split country
  code and national number and never inspects the national part. Temporary passwords use a
  weaker rule than chosen ones because they live for one use.
- **Permissions.** `require_rule` is stricter than `require_permission`: owner-only
  (`if_owner`) or permlevel rules do not count, because Frappe lets every user read `User`
  under such a rule. For `DocType`, `DocField`, `DocPerm` and `Custom DocPerm`, which Frappe
  never customises, `Custom DocPerm` rows count in addition to the standard ones.

## Routing

`api/router.py` fills the gaps Frappe leaves for a REST route; it repeats nothing Frappe
does. Frappe matches `API_URL_MAP`, calls `endpoint(**path_args)`, adds CORS,
Cache-Control and request-id (`process_response`) and maps `http_status_code`
(`handle_exception`). TLS and transport headers belong to nginx, 404/405 to Frappe.

Three things Frappe does not do for a custom rule:

1. Pass anything but path parameters. Body and query are in `frappe.form_dict`, already
   parsed (`make_form_dict`).
2. Leave a returned dict alone: Frappe nests it under `response["data"]`, double-wrapping
   the envelope. A returned `Response` avoids that.
3. Tell the middleware how a path authenticates. A route declares one scheme, and is
   registered with the middleware under it, so the two cannot drift.

`@route` options: `auth` is `"jwt"` (default), `"api_key"` (a Frappe API key, as the gateway
sends for partners) or `"public"`; `roles` applies to `"api_key"` only;
`auth=("jwt", "api_key")` is a transition for callers moving off API keys;
`allow_guest=True` is the old spelling of `"public"`. A path takes one scheme for all its
methods. `cache_seconds` opts a GET into `Cache-Control: private, max-age=N` (Frappe's
default is `no-store`). `security`, `request_types` and `response_types` only describe the
route to the OpenAPI generator. The wrapper is what is registered; the module-level name
stays the original function. Exceptions are not caught here: `@handle_api_errors` envelopes
them, and anything escaping it is better served by Frappe's own handler.

`ensure_routes_registered` runs as a `before_request` hook in every worker, because the rule
list and the middleware registry are per-process state. A consuming app that declares routes
with `rest` calls `make_route_registrar(prefix, modules)` for the same effect.

## Authentication middleware

One `auth_hook` serves every consuming app. Each app registers its API namespace with
`register_namespace(prefix, exempt_paths, api_key_paths, jwt_or_api_key_paths, revocation_check)`. Everything unregistered (desk, standard Frappe APIs) keeps Frappe's own
auth. The registry keeps this app free of knowledge of its consumers.

Call `register_namespace` from the consumer's `after_app_install` or module import, anywhere
that runs in every worker: the registry is per-process, so registering inside a request
handler would protect only the worker that served it. A path registered as both public and
API-key raises. Paths are exact or carry `<param>` / `{param}` segments.
`revocation_check(user) -> str | None` lets a consumer invalidate live tokens on its own
conditions; a returned string is the rejection reason.

**One scheme per path.**

| Scheme    | Accepts                                                                                                     | Refuses                                          |
| --------- | ----------------------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| `jwt`     | Bearer JWT (ours or an IAM token), or an IAM access cookie                                                  | `token`/`Basic` credentials, desk `sid` sessions |
| `api_key` | A session Frappe set from `Authorization: token <key>:<secret>`, optionally holding one of the path's roles | anything else                                    |
| `public`  | nothing required                                                                                            |                                                  |

A path may take both `jwt` and `api_key` as a transition: a `token` header goes the API-key
way, anything else the JWT way.

**Ordering.** `validate_auth_via_hooks` runs last in Frappe's `validate_auth`
(`frappe/auth.py:639`), after OAuth and API-key auth, and a desk `sid` cookie sets the user
earlier still. On a JWT path that session is not trusted, or anyone holding an API key or a
desk session would skip the JWT checks (`revocation_check`, `must_change_password`, the
`scope` re-check). On an API-key path it is the credential, and the header scheme proves
where it came from.

**The Bearer collision.** Frappe's `validate_oauth` claims `Bearer` and runs first
(`auth.py:637`): it looks our token up in `OAuth Bearer Token`, misses, and swallows the
error. The cost is one wasted query per request. It works by accident, and that accident is
load-bearing: if Frappe ever makes that path throw, the fix is a distinct Authorization
scheme, not a patch to the exception handling.

**Refusals are uniform.** The client gets one undifferentiated 401 whether a token was
expired, forged or revoked, since telling them helps work out which half of an attempt
worked. The reason goes to the `security.auth_failure` log event, not an Error Log row (a
database write any caller could trigger). On an exempt path a failing cookie means "no
credentials", logged at INFO.

**CSRF.** A cookie alone proves nothing about who made a request. For cookie-authenticated,
state-changing requests IAM's CSRF token, readable by the page but not by another site, must
be repeated in a header. Bearer requests are exempt.

**Delegated users.** Login through an IAM resolves or creates the local user, syncs roles,
and runs the login hooks once per token. Frappe commits only unsafe methods, so on GET,
HEAD and OPTIONS the middleware commits itself, and only when something changed.

## Tokens and sessions

Two token types, deliberately different in kind.

- **Access token**: a signed JWT, verified with no I/O. Nothing consults storage, which is
  what makes it cheap and impossible to revoke before it expires, hence the short TTL.
- **Refresh token**: opaque random bytes checked against a stored SHA-256 hash. Revocable
  because verifying it is a lookup; it buys that with a database round trip and is presented
  rarely enough for that to be right. Only the hash is stored, so a database disclosure
  yields no replayable token. SHA-256 and not a slow KDF is correct: the input is 256 bits of
  CSPRNG output, with no low-entropy guess space to defend, and refresh is on the hot path.

The wire format of a token is not the HTTP contract clients code against, so `api/tokens.py`
and `api/jwt_keys.py` sit outside `api/v1/` and version independently. `TokenError` is one
exception for every failure so a response never says which half of a forgery worked.

**Refresh rotates unconditionally.** The row is deleted whether the exchange succeeds or
fails, under a row lock, so a replayed or concurrent token cannot mint a second pair. A
disabled user, an expired row, or a temporary password issued since is refused after the
delete. `on_logout` revokes every refresh token on a desk logout, otherwise the user would
believe they were out while the service still honoured their tokens.

**Roles** come only from the server, never from the caller. The three ambient roles are
dropped (`get_roles` adds them from user type, `frappe/permissions.py:558-560`), as they are
implied by authenticating. This is not Frappe's `AUTOMATIC_ROLES`, which also holds
"Administrator". For the Administrator user `get_roles` returns every Role on the site, so
that one token carries a claim per role: cap it if it ever lands on a hot path.

**Scoped tokens.** A client may ask for a subset of the roles the user already holds, and the
token records the narrowing in its `scope` claim. It can never add a role; a name not held
is rejected rather than dropped. The scope narrows what consumers can branch on. It does not
narrow Frappe's DocPerm layer, because `frappe.set_user()` re-derives the full role set from
a process-wide cache that cannot be safely overridden per request. Treat it as defence in
depth, and the middleware re-checks it against live roles on every request.

**Controller endpoints** (`api/v1/auth.py`) are reached over REST only; nothing is
`@frappe.whitelist`ed. `@route` does no annotation coercion, so every endpoint that takes
arguments carries `@validate_request`, the only input guard, since Frappe's guest-input
sanitisation runs on the RPC path only. These paths are exempt in every consumer's
namespace: they are how a caller obtains the token the middleware demands.

## Accounts and recovery

Accounts are keyed by an opaque synthetic address that is never shown to the holder, so the
string a person types at login must be looked up. `create_account` is the one place an
account is created, shared by self-registration and admin onboarding; role policy belongs to
the caller, and it only checks that each role exists.

**Identifier resolution** lives in this app, not in Frappe's `allow_login_using_mobile_number`
/ `allow_login_using_user_name`. Those are site-wide and would change desk login, and the
username one is unsafe here: `User.validate_username` fills a blank username from
`first_name` (`user.py:744`) and blanks it on collision (`user.py:753-758`), so every account
would answer to its owner's first name. Ambiguity fails closed: `oan_login_email` and
`mobile_no` are unique in the database, but silently taking the first of two rows would turn
a future loss of that guarantee into an account takeover. Accounts provisioned by IAM login
resolve to None, so every password flow (login, reset, temporary password) leaves them
passwordless; a password set through a reset mail would outlive the person's removal from
the identity provider.

**The login email is stored twice**, in `User.oan_login_email` (authoritative, read by
resolution) and `Contact Email` (so the rest of Frappe finds it). One function,
`set_login_email`, writes both, since two writable homes drift. It is not routed: who may
change a login handle is the consuming app's policy.

**Forgot password** has one endpoint and two deliveries: a numeric code by email, or by SMS
for a phone-only account, because Frappe would otherwise mail a synthetic address with no
mailbox. The caller is not told which. Every path returns the same message and status as
Frappe's own `reset_password`: unknown identifier, disabled account, no SMS gateway and a
successful send are indistinguishable in the response. Timing is not flattened on purpose;
paths differ (a synchronous `sendmail`, a pbkdf2 hash, an immediate return) and padding to
the slowest would hand an attacker a way to tie up workers. The rate limit makes the
remaining signal impractical to harvest; it is not zero.

The SMS code is stored as a pbkdf2 hash, not a SHA-256 like Frappe's emailed key, because a
six-digit code against a fast hash can be enumerated from a Redis dump in milliseconds. It is
destroyed on success and on exhausting its attempts, so it can be guessed at only a bounded
number of times; burning it at the cap is what makes the six-digit space a control. A
verified code is exchanged for a freshly minted reset key, so both channels run the same
`update_password` (strength test, `logout_on_password_reset`, `last_password_reset_date`,
key clearing) instead of a second implementation that would drift. Completing a reset
revokes every refresh token, or the reset a user does because they were compromised would
leave the attacker's session running.

**Temporary passwords.** `issue_temporary_password` is the one place one is written (new
account, or reissue after a forgotten password). It is not routed, so a consuming app must
check its caller may manage that account first, and the caller commits. The account can
authenticate with it but cannot open a session until `set_initial_password` replaces it, and
any session it already holds ends at once: refresh tokens deleted, access tokens refused by
the middleware, Frappe sessions cleared. `set_initial_password` is Guest-reachable by
necessity, since login refuses to mint a token while the flag is set. It re-verifies the
password through the same `LoginManager.authenticate`, so guessing trips the same lockout,
and every refusal is the same "Invalid login credentials", so it cannot become an
unauthenticated change-password endpoint or reveal which accounts hold a temporary password.

**IAM session endpoints** accept the IAM access token in the body, not as Bearer: the
middleware validates a Bearer token even on guest routes, and an expired one would be refused
before reaching them. The token's unverified `iss` picks the login option, the same rule the
middleware uses. That is safe: a forged `iss` only picks which configured IAM receives the
caller's own cookies, and that IAM checks the session. IAM failures are returned, not raised,
as 502 (unusable answer, with IAM's body in `details["upstream"]`) or 503 (down), because
`handle_api_errors` writes an Error Log row for every 5xx and these endpoints are
guest-reachable; `iam_tokens` logs each failure once per window.

## Idempotency

`@idempotent` makes an endpoint safe to retry on a flaky network via the `Idempotency-Key`
header. Keep it innermost, under `@handle_api_errors`.

The key is stored in the database, in the same transaction as the endpoint's writes. Redis
cannot do that: a key written before the commit can answer "done" for a rolled-back record,
and one written after is lost if the worker dies in between, so the retry duplicates.

- No header: the endpoint runs as before, unless `required=True`.
- First time: a row named `sha256(caller, method, path, key)` is inserted, the endpoint runs,
  and its response is stored. A raised error rolls the row back, so a failed first attempt is
  never replayed. A returned response with status 400 or above is not kept either.
- A retry during the first request waits up to `IN_FLIGHT_WAIT` seconds on the unique
  insert, then gets 409. If the first commits meanwhile the insert fails as a duplicate and
  the stored response is replayed with `Idempotency-Replayed: true`; if it rolls back, the
  retry runs as the first.
- Same key, different body: 422 `IdempotencyKeyReused`.
- The key is scoped to caller, method and path; a guest is scoped by IP.
- The response is encrypted with the site key because it can hold personal data. Nothing
  identifies the caller on the row. Rows are purged hourly after
  `oan_idempotency_retention_hours` (default 24).
- Every decision is logged to `logs/oan_idempotency.log` and added to Frappe's monitor
  record when `monitor` is on. Outcomes: first, replay, in_progress, mismatch, released,
  invalid_key, key_required. Never the raw key or the path: the key is the client's secret
  and the path can hold a ticket id; `key` is the first 8 characters of the row hash.

## Rate limiting

`check_rate_limit(key, limit, window)` is a Redis `INCR` under Frappe's site-prefixed key:
atomic, so concurrent callers cannot both slip under the limit, and a counter with no expiry
gets one. It reads and writes the same key; an earlier version did not, so the count it read
was always 0 and nothing was limited. `rate_limit_per_user` keys on the session user, which
Frappe's own `rate_limit` cannot see; place it under `@handle_api_errors` so the 429 is
enveloped, and give endpoints that should share a budget the same `name`.

## Hooks for consuming apps

All are broadcast across installed apps; a failing or malformed subscriber is logged and
skipped, never fatal, except where noted.

| Hook                                                         | Called by                                            | Subscriber returns                                                   |
| ------------------------------------------------------------ | ---------------------------------------------------- | -------------------------------------------------------------------- |
| `on_user_registered`                                         | `register_user`                                      | nothing; initialise and link domain DocTypes                         |
| `on_user_profile(user_doc, roles)`                           | `GET /me`                                            | `(namespace, dict \| None)`, merged under `data.profiles[namespace]` |
| `on_metadata()`                                              | `GET /metadata`                                      | `(namespace, dict \| None)`                                          |
| `oan_auth_on_delegated_login(user, principal, login_option)` | the middleware, once per token, in app install order | `True` if it changed anything; raise `LoginDenied(reason)` to refuse |

`register_user`: guests may self-assign roles in `jwt_self_registerable_roles`; with none
requested `jwt_default_registration_role` is assigned if configured; authenticated
administrators may assign any valid role. No tokens are issued, since registering proves
nothing about who owns the email or phone number.

For `oan_auth_on_delegated_login`, `LoginDenied` propagates, and any other exception is logged
and re-raised: a broken hook refuses the request and never lets a user in without the check
it exists for. The profile sync covers what Frappe holds for a person (on `User`: names,
mobile, birth date, gender, language, time zone, picture; on a linked `Address`: the address
claim). Anything else, such as a national id, belongs to the consuming app's own records,
which read the principal in this hook.

## Delegated IAM login

Each enabled `OAN IAM Service` row (read through `settings.iam_services()`, cached until a row
changes) is a login option: one OpenG2P IAM API (`base_url`), one of its identity providers
(`provider_id`) and the exact `issuer` of that provider's tokens. `api/iam_tokens.py` makes
every call this app makes to IAM; `api/iam_users.py` owns the local users.

**Validation.** The frontend logs in against IAM, which proxies the configured identity
provider (Keycloak, eSignet, ...). This app hands the bearer token to the IAM of the row whose
`issuer` equals the token's `iss` and calls `GET /auth/get_user_profile`, which returns a
provider-neutral principal `{"sub", "name", "client_roles": {"<application>": [roles]}}`. IAM
does the signature, issuer and expiry checks. It accepts any issuer in its own
`login_providers` table and skips `aud`, and the staff and agent IAMs share that table, so
the strict issuer match here is what separates one login option's tokens from another's. A
token whose issuer is on no enabled row never reaches an IAM.

The principal is cached per row and token hash until the token's `exp`, so IAM is asked once
per token. IAM accepts a token until `exp` too, so the cache adds no revocation lag, and the
row lookup runs before the cache, so disabling a row cuts off its tokens on the next request.
The token's own claims are the base; IAM's answer is added but never replaces a claim the
token carries, except `IAM_AUTHORITATIVE_CLAIMS` (identity and roles). The token's claims are
trusted only after IAM has accepted it.

**More claims, best effort.** IAM's profile carries only `sub`, `name` and roles. For a row
with a `userinfo_url` (eSignet keeps phone, birthdate, national id there) the provider's
userinfo claims are added; `/auth/get_logged_in_user` adds email and given/family name, once
per token, when the login hooks run. Failures leave the principal as it was, so an outage
never blocks a sign-in; the subject must match and reserved claims are never replaced. A
signed userinfo answer is checked against `jwks_url` when the row has one; without it the
signature is not checked, because the answer came from the configured endpoint over https (or
loopback) in reply to the caller's own token and the subject is compared afterwards, which
suits a provider that signs with a key it does not publish.

**Session calls.** IAM has no refresh endpoint: its auth middleware refreshes an expired
access token on any authenticated route, from the session cookie, answering with new cookies,
so `refresh` calls the cheapest such route and relays IAM's `Set-Cookie` headers to the
browser unchanged. `logout` relays the cookie-clearing headers and returns the provider logout
URL; a 401 from IAM is not an error, since no session is left. The provider call is made
server-to-server and only over https (or loopback), because it carries the user's ID token.
A 4xx or malformed body means the row and the IAM disagree (wrong `base_url`/`provider_id`):
`IAMBadResponseError`, a 502, not a 503. `origin_of` normalises a URL to `scheme://host[:port]`
and refuses credentials, whitespace, control characters and backslashes, since browsers and
urllib disagree on where such a host ends, which is how open-redirect checks are bypassed.

**Local users.** Identity is the login option's `key` plus the principal's `sub`, the
provider's stable user id, which survives a change of email or username. The key is part of it
because two providers' `sub` values can collide, and it is why a row's `key` cannot change. The
local `User.name` is `<sha256(f"{key}:{sub}")[:32]>@iam.internal`, the same synthetic-name
convention as local accounts: hashing keeps it a valid lowercase email whatever characters the
`sub` has, and keeps case-sensitive subs distinct.

Accounts are created on first sign-in with no password and must never gain one: a password
would outlive the person's removal from the identity provider, so the local login, reset and
temporary-password flows refuse them (`is_delegated_user`). The login option is the only
source of their roles: exactly the row's `default_roles` plus the roles IAM lists under the
row's `application`, keeping those that exist in Frappe and are not in `REFUSED_ROLES`; empty
means no access. Because the principal is cached until `exp`, a role change at the provider
applies when the user gets a new token. Profile sync lets the provider's claims replace what
the account holds, leaves a claim it does not send as it is, derives `full_name` as Frappe
does, and keeps the personal `Address` in line (created only when the claim has a street, a
city and a Frappe `Country`).

## Operational logging

`api/operational_log.py` is structured logging shared by every OAN app: one JSON object per
line in `logs/oan.log` (stderr when `FRAPPE_STREAM_LOGGING` is set, as in a container), with a
UTC timestamp, level, `event` name and, inside a request or job, the `correlation_id`. It is
Frappe's own logger, so rotation and stream mode are the framework's; this adds the JSON
format, an INFO level (Frappe leaves `frappe.log_level` unset, which makes every logger ERROR
on a production bench) and masking.

- Nothing logs a request or response body, a header value or a query value. Logged values go
  through `redact`, which blanks credential keys, masks personal ones (an email keeps its first
  letter and domain, a phone its last two digits, free text is dropped) and scrubs the rest to a
  fixed depth. Free text goes through `scrub_text`, which removes credentials before the email
  pass could half-mask them and keeps the end when cutting, since a traceback's exception
  message is its last line. `scrub_traceback` also blanks variables named for a credential or a
  personal field, which Frappe's own blanking does not.
- Use `emit("area.what", level, **fields)` for an event and `log_error(title)` in an `except`
  block instead of `frappe.log_error`. `log_error` never raises (a failed store is noted as
  `error_log_failed`), writes the correlation id on the Error Log row's first line, and logs the
  title, exception type, last line (`summary`) and the traceback tail (`detail`).
- **Correlation id.** With Frappe's `monitor` on it is the monitor's trace id, so these lines,
  the monitor log, background jobs and Sentry share one. Otherwise it is the caller's
  `X-Request-Id` if that is a plain token of 8 to 64 characters; anything else (a space, quote,
  line break, too long) is how a client forges log lines and is replaced by a UUID. The envelope
  helpers read it as `request_id`, and it is the `X-Request-Id` response header. The request
  hooks that set it are in `request_log.py`.
- `security.auth_failure` is emitted where a refusal is decided: the middleware (`_reject`) and
  `handle_api_errors` for an endpoint answering 401. The caller sees one 401; the line records
  which kind of credential was offered (never the credential), from where, and for which account.
- `security.permission_denied` is emitted by `require_permission` when it refuses a caller: the
  masked user, the doctype, the permission type, the record id when the guard checked one, and
  the request's method, path and masked address. The caller sees one 403; the line says what was
  refused. Nothing from the request body is logged.

## Configuration

`config/settings.py` exposes lifetimes and identifiers as functions, not module constants:
site_config is re-read at runtime, and a constant would pin the value at worker boot, and a TTL
you cannot change without a restart is a TTL nobody changes during an incident. All keys in
`site_config.json` are optional:

```
"jwt_access_token_ttl": 900,
"jwt_refresh_token_ttl": 2592000,
"jwt_refresh_token_ttl_remember_me": 7776000,
"jwt_issuer": "oan-auth",
"password_reset_otp_ttl": 600,
"password_reset_otp_length": 6,
"password_reset_otp_max_attempts": 5,
"jwt_self_registerable_roles": []
```

`jwt_issuer` defaults to the site name, so tokens from a staging site fail closed against
production instead of being accepted through a shared secret by deployment accident.
`service_prefixes` are the bare prefixes of the roles and doctypes a deployment's services own
(`("A2C",)`); the admin endpoints expose only names matching one. A consuming app declares its
prefix with the `oan_service_prefix` hook, and the `service_prefix` site key (string or list)
takes precedence. Login through an IAM is not configured here but in `OAN IAM Service` rows.

## Signing keys

Tokens are signed RS256. Only this service holds a private key; every other party (Kong,
sibling apps) verifies with the public half, published as a JWKS at `/api/v1/auth/keys`, so
holding a verification key no longer confers the ability to mint, which a shared HS256 secret
got wrong. Key resolution is deliberately outside the versioned `api/v1/`: `v1` versions the
HTTP contract, and rotating a key must never need a new API version, nor a `v2` force a re-key.

Keys are indexed by `kid`. New tokens are signed with `jwt_current_kid`; every key still in
`jwt_private_keys` is published and accepted. Zero-downtime rotation: add the new kid, wait for
verifiers to pick up the JWKS, point `jwt_current_kid` at it, drop the old kid once the
longest-lived access token has expired.

```
"jwt_private_keys": {"v1": "keys/jwt_v1.pem", "v2": "keys/jwt_v2.pem"},
"jwt_current_kid": "v2"
```

Each value is a path to an unencrypted PEM key (relative paths resolve against the site
directory) or the PEM text itself, for deployments that inject secrets through the environment.
Generate one with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out jwt_v1.pem`.
The signing key is separate from `encryption_key` on purpose: that is Frappe's Fernet key for
data at rest and must stay stable for the life of the site, whereas rotating a signing key is
the response to a suspected leak and has to be cheap. One value serving both would make the cheap
action inherit the expensive one's cost, and the rotation would never happen.

## Validation messages

Pydantic's own messages ("Field required", "String should have at most 140 characters") do not
say which field they are about, and the API returns them as `details[<field>]`.
`api/field_errors.py` catches the `ValidationError` and rewrites each error by its `type` and
`ctx`, never by the English `msg`, because pydantic v2 has no per-field message override. The
templates in `_MESSAGES` are keyed by error type and use `ctx` names as placeholders, so a new
rule is one line: "Full name must not exceed 140 characters."

- **Labels** come from the schema: `Field(title=N_("Email or username"))`. Without a title the
  field name is spelled out ("phone_number" -> "Phone number"). A title on one schema's `name`
  does not rename another's.
- **Only built-in messages are rewritten**, and only when the numbers they quote are still on the
  error. A message a validator wrote is shown as written minus pydantic's "Value error, " prefix.
  An error already rewritten carries a `label` and passes through, so applying it twice is
  harmless; apps that build on this one do the same for their own schemas.
- **Codes for clients that translate themselves**: `validation_codes` returns the same fields as
  `{"code": <pydantic error type>, **limits}`, e.g. `{"code": "string_too_long", "max_length": 140}`.
  The text stays as the fallback. Which fields fail and the 400 code are decided elsewhere.
- **Translation.** Templates and titles are marked with `N_` for Frappe's extractor and translated
  with `_()` when a message is built, a label as a whole phrase, never word by word. A label
  spelled out from a field name is not in the catalogue until someone adds it; give the field a
  `title` to have it extracted. Frappe has no plural forms, so the one-character wording is a
  separate string.

## Request logging

`api/request_log.py` sets the correlation id and writes one `http.request` line per request, for
every OAN app on the site, through two Frappe hooks. `begin` (`before_request`) runs before the
auth hooks, so a request the auth layer refuses still has an id and a start time. `end`
(`after_request`) runs in a `finally`, so it sees every outcome: handled envelopes, auth
refusals and the framework's own error pages. It sets the header and logs at a level from the
status. Frappe starts the session before `before_request` hooks and maintenance mode stops a
request before them, so a CSRF or session failure or a site in maintenance never reaches `begin`;
`end` still gives it an id and logs it without a duration.

Logged: method, scrubbed path, status, duration, sizes, the masked user and client address, a
trimmed user agent, the names of parameters and body fields, and the error `code`
(`frappe.local.oan_error_code`). Never logged: a body, a header other than the user agent, a
query or form value, the response `message` (it can echo what the caller sent), or a credential.
Events that need a reason are emitted where they are decided. `oan_slow_request_ms` in site
config (default 2000) is the duration above which a request logs at WARNING.

## Keycloak role mirroring

A delegated login turns the token's client roles under a login option's `application` into
Frappe roles of the same name (`iam_users.granted_roles`). The admin API creates and deletes the
Frappe role; `api/keycloak_roles.py` creates and deletes the client role of that name in the
Keycloak client of every login option, so the role a user is granted there is the role Frappe
knows.

Each option (one per realm) carries its own `admin_client_id` and `admin_client_secret` (a
Password field, encrypted at rest): a service-account client of that realm allowed to manage
clients. Realm and URL come from the option's `issuer` (`https://<host>/realms/<realm>`). An
option without them is not skipped when the caller brought a bearer token that same option
verified: Keycloak is asked with the caller's own token, so it enforces the caller's own
`manage-clients` right and no service account is needed. Any other option without them is
skipped. `client_role_names` reads the roles already on those clients, so the admin API treats a
role outside the service prefix as managed once someone has put it in Keycloak first.

## Data stored by this app

- **`OAN IAM Service`** is trust configuration: bearer tokens are sent to `base_url`, `issuer`
  decides which tokens are accepted, `application` and `default_roles` decide which roles are
  granted. Who may start a login, and where it returns to, is decided at the gateway. DocPerm is
  System Manager only and the admin API never exposes the doctype.
- **`OAN User Refresh Token`** stores one issued token as a hash. Its `permissions` array is
  deliberately empty: no role may touch it through the ORM or REST. Every access goes through
  `api/v1/auth.py` with `ignore_permissions=True`, which keeps the code that can touch live
  session state small enough to audit. Expired rows are pruned daily by Frappe's Log Settings job
  with `frappe.db.delete`; that is housekeeping, not a control, since `refresh()` re-checks
  `expires_at` on every exchange.
- **`OAN Idempotency Key`** keeps a request answered once so a retry gets the same answer, written
  in the same transaction as the endpoint's own writes. Its permissions are empty too. The hourly
  `purge_expired` deletes in batches that each commit, because one `DELETE` over millions of rows
  is a long transaction that holds locks and swells the binlog and undo log; rows are found
  through the index on `creation`.
- **A delegated user's picture** comes from the `picture` claim onto `User.user_image`. eSignet
  sends base64 text, not a URL, and it is untrusted bytes: decoded under a size cap, accepted only
  if its content is really a JPEG or PNG, and re-encoded so no metadata survives. A URL is never
  fetched. The file is private, since it is a person's face.

## Fields added to `User`

`setup/install.py` adds fields to a doctype this app does not own. It runs from two places
because `bench install-app` marks every patch in `patches.txt` as applied without running it
(`frappe/installer.py:357-358`) and only then fires `after_install`: a patch alone would update
existing sites and skip every new one, including the site CI builds from scratch. So the patch
covers existing sites, `after_install` covers fresh ones, and both call one function.
`create_custom_field` no-ops when the field exists (`custom_field.py:305`).

- **`oan_login_email`** is the address an account signs in with. It is not the primary key
  because `name` propagates into `owner` and `modified_by` on every row a user touches, and
  Frappe's only way to change it, `rename_doc`, rewrites both columns across every table on the
  site (`user.py:675`); in its own field a change is a one-row UPDATE. It cannot live in
  `User.email`, which `validate()` reassigns to `name` on every save (`user.py:222`). It is not
  read from `Contact Email`, a child table with no unique constraint or index, where uniqueness
  would rest on a check a concurrent registration can race and every login would pay a join;
  `Contact Email` is written as contact data but never consulted by the resolver. Upstream issue
  #26189 describes Frappe moving to this shape, and it is open and breaking, so the field is
  provided here.
- **`oan_must_change_password`** is set while an account holds a temporary password, which
  someone else chose and so knows. While set, login refuses to mint tokens, refresh refuses to
  rotate them and the middleware refuses the ones already issued; only `set_initial_password`
  clears it, by replacing the password. It is read-only so nothing a form or client sends can
  clear it.
- **`da_registry_id`** is the DA-ID the DA Registry issued for the person, filled by IAM login
  from the principal's `da_id` and used by consuming apps such as da_services to bind a User to
  their DA record. It is unique, so one DA-ID belongs to one User; non-DA accounts leave it NULL,
  which a unique index allows in any number.

## OpenAPI and gateway generation

Build-time tooling, run from an app's `openapi/generate_openapi_spec.py`. Nothing under `api/`
imports it. What can come from the code does: `@rest(...)` gives the path, methods, auth scheme,
success status and gateway tier; `@validate_request(Model)` the request body (or the query string
of a GET), so the documented contract is the validation that runs; `@api_doc(...)` the summary,
description, tags and `response_model`. Handlers that predate `response_model` return plain dicts
and are described by hand. An app's script is one call:

```python
from oan_auth_service.openapi_generator import generate_spec_and_gateway

generate_spec_and_gateway(app_name="oan-da-services", module="da_services",
    title="OAN DA Services API", upstream_host_env="DA_SERVICES_UPSTREAM_HOST", tiers=TIERS,
    openapi_dir=Path(__file__).parent, gateway_dir=Path(__file__).parent.parent / "apisix")
```

`module` is the package whose modules are all imported so every route is found; `modules` pins
the import order; `gateway=False` writes the specs only. Anything an app cannot declare on the
endpoint is passed in: `schemas` and `envelopes` (a hand-written response catalog, copied so a
second build starts clean) and these optional hooks, called with the handler's function name:
`tag_for`, `response_for`, `query_parameters_for`, `security_for` (default bearer, none for a
public route) and `customize_operation` (the last word on a finished operation).

**APISIX config** (`gateway_apisix.py`) builds an ADC document from the spec, shared by every app
that fronts its REST API with APISIX. Each app keeps its throttling tiers and its
`(method, path) -> tier` table. `oan_auth_service` is a library installed into each bench, not a
service, so its endpoints are added by every app with `with_auth_routes`.

- Routes are grouped by policy, not URL: one per (tier, auth, method), carrying every path of the
  group in `uris`. A path joins the gateway by being given a tier. Each route carries its tier's
  limit-count, counted on its own route rather than across the tier.
- ADC has no plugin_config entity and no env substitution, so each route carries its plugins
  inline, and deployment values (upstream, CORS origins, Redis host) are read from the environment
  at generation time with no defaults: a missing variable stops the generator rather than shipping
  a development value. `env(..., default=...)` is only for a value that is a real default
  everywhere, such as an empty cookie prefix.
- Everything is labelled `app: <app>`, so `adc sync --label-selector app=<app>` touches only that
  app and several apps can share one APISIX. `hosts` restricts routes to given Host headers so
  apps with the same `/v1/auth/*` paths can share it.
- `gateway_jwt=False` (default): the gateway rate-limits, caps bodies and handles CORS but does
  not verify tokens; Frappe's `auth_hooks` middleware accepts both this app's tokens and IAM
  tokens. `True` adds `jwt-auth` on bearer routes, accepting only the given `consumers`.
- Paths come from the public spec (`/v1/...`); a service-level `proxy-rewrite` sends them to
  Frappe as `/api/v1/...`.
- Service plugins are CORS and the body cap. `request-id` and `prometheus` are gateway-wide
  global rules owned by the central gateway config (oan-helm `environments/<env>/values/apisix.yaml`).
  `cors=False` suits a server-to-server service, since CORS neither identifies nor restricts
  API-key consumers; the origin regex is anchored so `https://app.example.com` cannot match
  `https://app.example.com.evil.net`.
- **Realtime.** `socket_service` fronts Frappe's Node socket.io server. Its handshake accepts an
  `Authorization` header or the desk `sid` cookie, forwarded to `frappe.realtime.get_user_info`
  on the host named by `Origin` (after checking `Origin` and `Host` match). A browser cannot set
  headers on a WebSocket and its session token is in a cookie Frappe does not read, so the
  gateway translates: native clients send `Authorization: Bearer` unchanged; browsers get one
  route per `session_cookies` entry copying that cookie into `Authorization: Bearer`, tried in
  order, each matching only when no earlier entry's cookie is present. Frappe still verifies the
  token through this app's `auth_hooks`. Browser routes match only an `Origin` in
  `browser_origins`, since a cookie is sent on its own and otherwise any site could open a socket
  as the signed-in user; Frappe's own check cannot do this because the gateway replaces `Origin`.
  Unmatched requests get a 404 from the gateway. `Origin` and `Host` are set to
  `frappe_web_origin`, never a client value like `$host`, since Node sends the token and its
  socket secret there. The `Cookie` header is always removed so the desk `sid` never reaches Node.
  Each `session_cookies` entry: `name` (route suffix), `cookie` (holds the token), `require`
  (other cookies that must be present, optional).
- **Helm.** `write_helm_templates` emits the ADC document as APISIX Ingress Controller resources:
  one ApisixRoute per ADC service, one ApisixUpstream per backend Service (rewritten Host,
  timeouts, retries), one ApisixConsumer per consumer except `SHARED_CONSUMERS`. `backends` maps
  each service to its Kubernetes Service name and port placeholders; `values` maps the app's
  placeholders to `.Values` paths on top of `HELM_COMMON_VALUES`. For an app in another cluster,
  `helm_external` switches on the external host value: the ApisixUpstream then lists each host as a
  node (with the app's optional `healthCheck` block) and routes reference it by name; unset, the
  `externalNodes` block is dropped and routes keep `backends`, resolving the in-cluster Service.

## Testing helpers

`oan_auth_service.testing` is shared by every app depending on this one. Plain functions, no base
class, so callers keep their own test class. `api_request(dispatch, ...)` sends one request
through the JWT middleware and `dispatch` as the gateway would: `user` mints a token for that
user, `token` sends one as given, neither sends no credentials. The session user is restored
afterwards so one call cannot leak a login into the next. `dispatch_request` is the default
`dispatch`: it matches the path as given (`/api/v1/...`), answers an unknown path or wrong method
with werkzeug's error response, and leaves authentication to the middleware. An app calls its own
`ensure_routes_registered()` first.
