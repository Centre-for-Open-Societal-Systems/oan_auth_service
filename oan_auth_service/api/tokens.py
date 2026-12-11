"""Encoding and decoding of the access (JWT) and refresh (opaque) tokens. See docs/ARCHITECTURE.md, Tokens and sessions."""

import hashlib
import secrets as pysecrets
from datetime import UTC, datetime, timedelta

import frappe
import jwt

from oan_auth_service.api.jwt_keys import ALGORITHM, get_signing_key, get_verification_key
from oan_auth_service.config import settings

ACCESS_TOKEN_TYPE = "access"

# Set by this module; an `on_access_token_claims` hook may not replace them.
RESERVED_CLAIMS = frozenset({"iss", "sub", "aud", "iat", "nbf", "exp", "azp", "typ", "jti", "roles", "scope"})

# 32 bytes of CSPRNG output, url-safe base64 encoded.
REFRESH_TOKEN_BYTES = 32


class TokenError(Exception):
	"""A presented token is absent, malformed, expired or not ours. One exception for every failure on purpose."""


def issue_access_token(user: str, roles: list[str], scope: list[str] | None = None) -> tuple[str, int]:
	"""Mint a signed access token for `user`, optionally narrowed to `scope`. Returns (token, ttl_seconds)."""
	kid, private_key = get_signing_key()
	ttl = settings.access_token_ttl()
	now = datetime.now(UTC)

	claims = {
		"iss": settings.issuer(),
		"sub": user,
		"iat": now,
		"exp": now + timedelta(seconds=ttl),
		# Distinguishes an access token from any other JWT the site might sign
		# with the same key. Without it, a token minted for another purpose that
		# happens to carry a `sub` would authenticate a request.
		"typ": ACCESS_TOKEN_TYPE,
		# Identifies this specific token in logs without logging the token.
		"jti": pysecrets.token_urlsafe(16),
		"roles": roles,
	}

	if scope is not None:
		claims["scope"] = scope

	# Consuming apps add claims their own clients read straight from the token
	# (for example a user type used for routing). Registered claims are not theirs
	# to override. A hook is on the sign-in path of every app, so a failing one is
	# logged and skipped rather than allowed to break token issuance.
	for hook_path in frappe.get_hooks("on_access_token_claims"):
		try:
			extra = frappe.get_attr(hook_path)(user=user, roles=roles)
		except Exception:
			frappe.log_error(
				title=f"on_access_token_claims hook failed: {hook_path}",
				message=frappe.get_traceback(),
			)
			continue
		if extra is None:
			continue
		if not isinstance(extra, dict):
			frappe.log_error(
				title=f"on_access_token_claims hook invalid return: {hook_path}",
				message=f"Expected dict | None, got {type(extra).__name__}: {extra!r}",
			)
			continue
		claims.update({k: v for k, v in extra.items() if k not in RESERVED_CLAIMS})

	token = jwt.encode(claims, private_key, algorithm=ALGORITHM, headers={"kid": kid})
	return token, ttl


def decode_access_token(token: str) -> dict:
	"""Verify `token` and return its claims, or raise TokenError."""
	if not token:
		raise TokenError("No token presented")

	# The kid is read from the unverified header, which is safe only because it
	# selects a key rather than granting anything: an attacker naming a kid they
	# like still has to produce a signature under that key.
	try:
		kid = jwt.get_unverified_header(token).get("kid")
	except jwt.PyJWTError:
		raise TokenError("Malformed token header")

	public_key = get_verification_key(kid)
	if not public_key:
		raise TokenError("Token names an unknown signing key")

	try:
		claims = jwt.decode(
			token,
			public_key,
			# Pinned, never read from the header: accepting the header's `alg`
			# is what lets an HS256 token signed with the *public* key as an
			# HMAC secret pass verification.
			algorithms=[ALGORITHM],
			issuer=settings.issuer(),
			options={"require": ["exp", "iat", "sub", "iss"]},
		)
	except jwt.PyJWTError:
		raise TokenError("Token failed verification")

	if claims.get("typ") != ACCESS_TOKEN_TYPE:
		raise TokenError("Token is not an access token")

	return claims


def generate_refresh_token() -> str:
	"""Return a fresh opaque refresh token. Never stored in this form."""
	return pysecrets.token_urlsafe(REFRESH_TOKEN_BYTES)


def hash_refresh_token(token: str) -> str:
	"""Return the SHA-256 hex digest stored in place of the token itself."""
	return hashlib.sha256(token.encode()).hexdigest()


def resolve_roles(user: str) -> list[str]:
	"""Return the roles that go into a token, as the server resolved them. See docs/ARCHITECTURE.md."""
	from frappe.permissions import ALL_USER_ROLE, GUEST_ROLE, SYSTEM_USER_ROLE

	ambient = {ALL_USER_ROLE, GUEST_ROLE, SYSTEM_USER_ROLE}
	return sorted(r for r in frappe.get_roles(user) if r not in ambient)
