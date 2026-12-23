"""Client for the OpenG2P IAM services behind the login options: token validation, session refresh and logout.

See docs/ARCHITECTURE.md, Delegated IAM login.
"""

import hashlib
import ipaddress
import time
from urllib.parse import urlparse

import frappe
import jwt
import requests

from oan_auth_service.api.tokens import TokenError
from oan_auth_service.config import settings

# One Error Log row per window during an IAM outage, not one per failing request.
OUTAGE_LOG_WINDOW_SEC = 60
_DEFAULT_PORTS = {"http": 80, "https": 443}
_REDIRECT_STATUSES = (301, 302, 303, 307, 308)


class IAMUnavailableError(Exception):
	"""IAM could not be asked (unreachable, timed out or answered 5xx).

	Deliberately not a `TokenError`: the token was not judged, so the caller
	should get a 503, not a 401 that a frontend reads as an expired session.
	"""


class IAMBadResponseError(Exception):
	"""IAM answered with something this app cannot use (a 4xx or malformed body): a 502, not a 503."""

	def __init__(self, detail: str = "", upstream_status: int | None = None, upstream_body=None):
		super().__init__(detail)
		self.upstream_status = upstream_status
		self.upstream_body = upstream_body


def _log_once(cache_key: str, window: int, title: str, message: str) -> None:
	"""Write one Error Log row per `window` seconds for `cache_key`, not one per request."""
	if frappe.cache.get_value(cache_key):
		return
	frappe.cache.set_value(cache_key, 1, expires_in_sec=window)
	frappe.log_error(title=title, message=message)


UPSTREAM_BODY_LIMIT = 2048


def _iam_unavailable(detail: str) -> IAMUnavailableError:
	_log_once(
		"oan_auth:iam_outage_logged", OUTAGE_LOG_WINDOW_SEC, "oan_auth_service: IAM unavailable", detail
	)
	return IAMUnavailableError(detail)


def _iam_bad_response(service, detail: str, response=None) -> IAMBadResponseError:
	_log_once(
		f"oan_auth:iam_bad_response_logged:{service.key}",
		OUTAGE_LOG_WINDOW_SEC,
		"oan_auth_service: IAM bad response",
		f"Login option {service.key!r}: {detail}",
	)
	if response is None:
		return IAMBadResponseError(detail, None, None)
	# IAM's status and body as sent: parsed JSON when it parses, else its text cut to a safe length.
	try:
		return IAMBadResponseError(detail, response.status_code, response.json())
	except ValueError:
		return IAMBadResponseError(detail, response.status_code, (response.text or "")[:UPSTREAM_BODY_LIMIT])


def _is_loopback_host(host: str) -> bool:
	"""`localhost`, `*.localhost` (RFC 6761) or a loopback IP literal. No DNS.

	Same rule browsers use for "potentially trustworthy" origins (W3C Secure Contexts).
	"""
	if host == "localhost" or host.endswith(".localhost"):
		return True
	try:
		return ipaddress.ip_address(host).is_loopback
	except ValueError:
		return False


def is_secure_url(url: str) -> bool:
	"""Whether `url` is https, or http to a loopback host (see `_is_loopback_host`)."""
	try:
		parsed = urlparse(url)
	except ValueError:
		return False
	if parsed.scheme == "https":
		return True
	return parsed.scheme == "http" and _is_loopback_host(parsed.hostname or "")


def origin_of(url: str) -> str | None:
	"""`scheme://host[:port]` of an absolute http(s) URL, or None for anything ambiguous or unsafe."""
	if not isinstance(url, str) or any(c.isspace() or c == "\\" or ord(c) < 32 for c in url):
		return None
	try:
		parsed = urlparse(url)
		port = parsed.port
	except ValueError:
		return None
	if (
		parsed.scheme not in _DEFAULT_PORTS
		or not parsed.hostname
		or parsed.username is not None
		or parsed.password is not None
	):
		return None
	host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
	origin = f"{parsed.scheme}://{host}"
	if port is not None and port != _DEFAULT_PORTS[parsed.scheme]:
		origin += f":{port}"
	return origin


def _require_https(base_url: str) -> None:
	"""Refuse to send bearer tokens or cookies to IAM over plain http.

	Rows are checked when saved; this repeats it at call time, so a row written
	around `validate()` still cannot leak a token. Loopback is exempt.
	"""
	if is_secure_url(base_url):
		return
	_log_once(
		"oan_auth:iam_insecure_url_logged",
		3600,
		"oan_auth_service: IAM base_url is not https",
		f"base_url={base_url!r} is plain http, so this login option is refused. Use an https URL.",
	)
	raise TokenError("IAM base_url must use https")


# Used when a token carries no readable `exp`: short enough that a revoked
# token does not linger, long enough to spare IAM a call per request.
FALLBACK_CACHE_TTL = 60


def peek_claims(token: str) -> dict:
	"""The token's payload without verifying anything, or `{}`.

	Only used to route the token. A forged claim gains nothing: IAM verifies the
	same token before anything is granted.
	"""
	try:
		claims = jwt.decode(token, options={"verify_signature": False})
	except jwt.PyJWTError:
		return {}
	return claims if isinstance(claims, dict) else {}


def peek_issuer(token: str) -> str | None:
	"""Return the token's `iss` without verifying anything, or None.

	Only used to route the token: our own issuer is verified in-process, any
	other goes to the IAM of the row with that issuer.
	"""
	iss = peek_claims(token).get("iss")
	return iss if isinstance(iss, str) else None


def service_for_token(token: str) -> frappe._dict:
	"""The enabled login option whose `issuer` is the token's `iss`, or raise TokenError.

	`azp` must be the row's `client_id` only on a row with `default_roles`: those are granted to
	any accepted token, so without it any client of the issuer would get them. Other rows grant
	only the IAM's `client_roles`, so any client is accepted, as the OpenG2P registries do.

	No IAM is called for a token this refuses. Reading `azp` unverified is safe:
	IAM verifies the same token next, and the request fails if it does not.
	"""
	claims = peek_claims(token)
	iss = claims.get("iss")
	azp = claims.get("azp")
	service = settings.iam_service_for_issuer(iss, azp=azp)
	if service is None:
		raise TokenError("Token issuer is not an enabled login option")
	if service.default_roles and service.client_id and azp != service.client_id:
		raise TokenError(f"Token azp does not match the client_id of login option {service.key!r}")
	return service


def principal_cache_key(service, token: str) -> str:
	return f"oan_auth:iam_principal:{service.key}:{token_digest(token)}"


def token_digest(token: str) -> str:
	return hashlib.sha256(token.encode()).hexdigest()


# The claims of the principal IAM always decides, whatever the token itself carries.
IAM_AUTHORITATIVE_CLAIMS = ("sub", "client_roles")


def get_principal(token: str, service) -> dict:
	"""The identity, roles and details `service`'s IAM gives for `token`, or raise TokenError. Cached until `exp`."""
	key = principal_cache_key(service, token)
	principal = frappe.cache.get_value(key)
	if principal:
		return principal

	fetched = fetch_principal(token, service)  # raises TokenError if IAM rejects the token
	principal = dict(peek_claims(token))
	for claim, value in fetched.items():
		principal.setdefault(claim, value)
	# Who the caller is and what they are granted come from IAM only: a provider's own
	# `client_roles` claim has another shape (a list, not `{application: [roles]}`).
	for claim in IAM_AUTHORITATIVE_CLAIMS:
		if claim in fetched:
			principal[claim] = fetched[claim]
		else:
			principal.pop(claim, None)
	try:
		if not hasattr(frappe.local, "_iam_full_principal"):
			frappe.local._iam_full_principal = {}
		frappe.local._iam_full_principal[token] = principal
	except Exception:
		pass
	frappe.cache.set_value(key, principal, expires_in_sec=seconds_until_expiry(token))
	return principal


def fetch_principal(token: str, service) -> dict:
	"""Ask IAM, and the provider's userinfo, for the full principal of `token`. Never cached."""
	# Refused locally, saving an IAM call per expired token: browsers keep
	# sending expired cookies. Unverified is enough to refuse; a forged future
	# `exp` gains nothing, IAM checks it next.
	exp = peek_claims(token).get("exp")
	if isinstance(exp, int | float) and exp <= time.time():
		raise TokenError("Token has expired")

	_require_https(service.base_url)

	try:
		response = requests.get(
			f"{service.base_url}/auth/get_user_profile",
			headers={"Authorization": f"Bearer {token}"},
			timeout=service.request_timeout,
			allow_redirects=False,
		)
	except requests.RequestException as exc:
		raise _iam_unavailable(f"Could not reach IAM: {exc}")

	if response.status_code >= 500:
		raise _iam_unavailable(f"IAM answered {response.status_code}")
	if response.status_code != 200:
		raise TokenError(f"IAM rejected the token ({response.status_code})")

	try:
		principal = response.json()
	except ValueError:
		frappe.log_error(
			title="oan_auth_service: IAM bad response", message="IAM returned 200 with a non-JSON body"
		)
		raise TokenError("IAM returned a non-JSON response")
	if not isinstance(principal, dict):
		frappe.log_error(
			title="oan_auth_service: IAM bad response", message="IAM returned 200 with a non-object JSON body"
		)
		raise TokenError("IAM returned an unexpected response")
	if not principal.get("sub"):
		raise TokenError("IAM principal has no sub")

	# A wrong `application` is silent otherwise: the token validates and carries no roles. Rows
	# that rely on `default_roles` alone (eSignet) have no `application` and never warn.
	if service.application and not (principal.get("client_roles") or {}).get(service.application):
		_log_once(
			f"oan_auth:iam_no_application_roles_logged:{service.key}",
			3600,
			"oan_auth_service: IAM token has no roles for application",
			f"Login option {service.key!r}: a token of {principal.get('sub')!r} has no client_roles under "
			f"application {service.application!r}. Check that application is the Keycloak client id the "
			"roles are assigned under.",
		)
	return _with_userinfo(service, token, principal)


# What the identity provider's userinfo may add to the principal. It may never
# replace what the validated token and IAM said about who the caller is.
_USERINFO_RESERVED = frozenset(
	{"sub", "iss", "aud", "exp", "iat", "nbf", "client_roles", "scheme", "credentials"}
)
_USERINFO_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"]


def with_logged_in_user(service, token: str, principal: dict) -> dict:
	"""Add the claims of IAM's `/auth/get_logged_in_user` (email, names) to `principal`, best effort."""
	try:
		response = requests.get(
			f"{service.base_url}/auth/get_logged_in_user",
			headers={"Authorization": f"Bearer {token}"},
			timeout=service.request_timeout,
			allow_redirects=False,
		)
		claims = response.json() if response.status_code == 200 else None
	except requests.RequestException, ValueError:
		return principal
	if not isinstance(claims, dict) or claims.get("sub") not in (None, principal.get("sub")):
		return principal
	given = {k: v for k, v in principal.items() if v not in (None, "")}
	extra = {k: v for k, v in claims.items() if k not in _USERINFO_RESERVED and v not in (None, "", {})}
	return {**extra, **given}


def _with_userinfo(service, token: str, principal: dict) -> dict:
	"""Add the identity provider's userinfo claims to `principal`, for a row with a `userinfo_url`. Best effort."""
	if not service.userinfo_url:
		return principal
	try:
		claims = _fetch_userinfo(service, token)
	except Exception as exc:
		_log_once(
			f"oan_auth:userinfo_failed_logged:{service.key}",
			OUTAGE_LOG_WINDOW_SEC,
			"oan_auth_service: userinfo unavailable",
			f"Login option {service.key!r}: {type(exc).__name__}: {exc}",
		)
		return principal
	if not claims:
		return principal
	if claims.get("sub") not in (None, principal.get("sub")):
		# Another person's data: never merged.
		frappe.log_error(
			title="oan_auth_service: userinfo sub mismatch",
			message=f"Login option {service.key!r}: userinfo is for another subject than the token.",
		)
		return principal
	# IAM's answer wins on a claim both gave, but an empty one (eSignet's token has no
	# `name`) does not hide the provider's.
	given = {k: v for k, v in principal.items() if v not in (None, "")}
	return {**{k: v for k, v in claims.items() if k not in _USERINFO_RESERVED}, **given}


def _fetch_userinfo(service, token: str) -> dict:
	"""Call the provider's userinfo endpoint with the access token and return its claims."""
	url = service.userinfo_url
	if not is_secure_url(url):
		raise TokenError("userinfo URL must use https")

	response = requests.get(
		url,
		headers={"Authorization": f"Bearer {token}"},
		timeout=service.request_timeout,
		allow_redirects=False,
	)
	if response.status_code != 200:
		raise TokenError(f"userinfo answered {response.status_code}")

	if "json" in response.headers.get("Content-Type", "") and not response.text.startswith("eyJ"):
		claims = response.json()
	elif service.jwks_url:
		if not is_secure_url(service.jwks_url):
			raise TokenError("keys URL must use https")
		signing_key = jwt.PyJWKClient(
			service.jwks_url, timeout=service.request_timeout
		).get_signing_key_from_jwt(response.text)
		claims = jwt.decode(
			response.text,
			signing_key.key,
			algorithms=_USERINFO_ALGORITHMS,
			options={"verify_aud": False, "require": ["sub"]},
			issuer=service.issuer,
		)
	else:
		claims = jwt.decode(response.text, options={"verify_signature": False})
	if not isinstance(claims, dict):
		raise TokenError("userinfo is not an object")
	return claims


def start_login(service, return_url: str) -> str:
	"""Start `service`'s login at its IAM and return the identity provider URL to send the browser to.

	IAM does not check `return_url`; the gateway decides who may call this.
	"""
	try:
		_require_https(service.base_url)
	except TokenError as exc:
		raise _iam_unavailable(str(exc))

	try:
		response = requests.post(
			f"{service.base_url}/auth/start_authentication_transaction",
			params={"id": service.provider_id, "redirect_uri": return_url},
			timeout=service.request_timeout,
			allow_redirects=False,
		)
	except requests.RequestException as exc:
		raise _iam_unavailable(f"Could not reach IAM: {exc}")

	if response.status_code >= 500:
		raise _iam_unavailable(f"IAM answered {response.status_code}")
	if response.status_code != 200:
		raise _iam_bad_response(
			service, f"start_authentication_transaction answered {response.status_code}", response
		)

	try:
		body = response.json()
	except ValueError:
		body = None
	redirect_url = body.get("redirectUrl") if isinstance(body, dict) else None
	if not isinstance(redirect_url, str) or urlparse(redirect_url).scheme not in ("http", "https"):
		raise _iam_bad_response(service, "start_authentication_transaction returned no http(s) redirectUrl")
	return redirect_url


def logout(service, cookies: dict[str, str]) -> tuple[list[str], str | None]:
	"""Log out of `service`'s IAM with the browser's cookies; returns its `Set-Cookie` headers and the provider logout URL."""
	try:
		_require_https(service.base_url)
	except TokenError as exc:
		raise _iam_unavailable(str(exc))

	# The staff and agent IAM log out on GET (and redirect to the provider); the
	# beneficiary IAM only on POST (it clears its cookies and answers 200). A 405
	# to the GET means the other kind, so the same call is retried as POST.
	url = f"{service.base_url}/auth/logout"
	try:
		response = requests.get(url, cookies=cookies, timeout=service.request_timeout, allow_redirects=False)
		if response.status_code == 405:
			response = requests.post(
				url, cookies=cookies, timeout=service.request_timeout, allow_redirects=False
			)
	except requests.RequestException as exc:
		raise _iam_unavailable(f"Could not reach IAM: {exc}")

	if response.status_code >= 500:
		raise _iam_unavailable(f"IAM answered {response.status_code}")

	set_cookies = _set_cookie_headers(response)
	if response.status_code in _REDIRECT_STATUSES:
		location = response.headers.get("Location")
		if location and urlparse(location).scheme in ("http", "https"):
			return set_cookies, location
		return set_cookies, None
	if response.status_code == 401 or 200 <= response.status_code < 300:
		return set_cookies, None
	raise _iam_bad_response(service, f"logout answered {response.status_code}", response)


def refresh(service, cookies: dict[str, str]) -> tuple[bool, list[str]]:
	"""Refresh the browser's session at `service`'s IAM; returns whether it was accepted and IAM's `Set-Cookie` headers."""
	try:
		_require_https(service.base_url)
	except TokenError as exc:
		raise _iam_unavailable(str(exc))

	try:
		response = requests.get(
			f"{service.base_url}/auth/get_user_profile",
			cookies=cookies,
			timeout=service.request_timeout,
			allow_redirects=False,
		)
	except requests.RequestException as exc:
		raise _iam_unavailable(f"Could not reach IAM: {exc}")

	if response.status_code >= 500:
		raise _iam_unavailable(f"IAM answered {response.status_code}")
	set_cookies = _set_cookie_headers(response)
	if response.status_code == 200:
		return True, set_cookies
	if response.status_code in (401, 403):
		return False, set_cookies
	raise _iam_bad_response(
		service, f"get_user_profile answered {response.status_code} to a refresh", response
	)


def end_provider_session(logout_url: str, service) -> bool:
	"""Call the identity provider's logout URL server-to-server, over https or loopback only."""
	if not is_secure_url(logout_url):
		return False
	try:
		response = requests.get(logout_url, timeout=service.request_timeout, allow_redirects=False)
	except requests.RequestException:
		return False
	return response.status_code < 400


def _set_cookie_headers(response) -> list[str]:
	"""Every `Set-Cookie` header of `response`, one string each.

	`response.headers` folds repeated headers into one comma-joined value, which
	cannot be split back safely (cookie `Expires` values contain commas).
	"""
	raw_headers = getattr(getattr(response, "raw", None), "headers", None)
	if raw_headers is not None and hasattr(raw_headers, "getlist"):
		return list(raw_headers.getlist("Set-Cookie"))
	value = response.headers.get("Set-Cookie")
	return [value] if value else []


# IAM's base cookie names (iam_core AuthCookieName). Read them through
# `cookie_name`, which applies a login option's prefix the way iam_core does.
ACCESS_COOKIE = "X-Access-Token"
ID_TOKEN_COOKIE = "X-ID-Token"
SESSION_COOKIE = "X-Session-Id"
CSRF_COOKIE = "X-CSRF-Token"
# iam_core never prefixes the CSRF header, only the cookie.
CSRF_HEADER = "X-CSRF-Token"
# The cookies IAM needs to log a session out (and, later, to refresh it).
SESSION_COOKIES = (ACCESS_COOKIE, ID_TOKEN_COOKIE, SESSION_COOKIE)


def cookie_name(base: str, prefix: str = "") -> str:
	"""`base` with an IAM cookie prefix applied (iam_core `cookie_name`)."""
	return f"{prefix or ''}{base}"


def seconds_until_expiry(token: str) -> int:
	# Read unverified: IAM has just verified this token, `exp` only sizes the cache.
	exp = peek_claims(token).get("exp")
	if not isinstance(exp, int | float) or not exp:
		return FALLBACK_CACHE_TTL
	return max(1, int(exp - time.time()))
