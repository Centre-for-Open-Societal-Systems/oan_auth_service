"""Login, registration and token lifecycle endpoints.

These must be listed as exempt paths by every consumer that registers a
namespace — they are how a caller obtains the token the middleware demands, so
requiring one here would deadlock.

Endpoints are reached over REST only (`@route`, e.g. `POST /api/v1/auth/login`).
There is no `/api/method/` RPC surface: nothing here is `@frappe.whitelist`ed.

`@route` registers the function object it is handed, with no annotation-based
coercion. Every endpoint taking arguments therefore carries `@validate_request`,
and the ones that do not (`get_me`, `get_public_keys`, `get_health`,
`get_metadata`) take no arguments. Keep it that way: an endpoint added later
with arguments but no `@validate_request` would have no input validation.

Frappe's guest-input sanitisation lives in `is_whitelisted`, which runs on the
RPC path only, so REST guest input is not HTML-sanitised: pydantic validators
are the sole input guard.
"""

import re
import secrets

import frappe
from frappe import N_, _
from frappe.rate_limiter import rate_limit
from frappe.utils import cint
from frappe.utils.password import passlibctx
from pydantic import BaseModel, Field, field_validator, model_validator

from oan_auth_service.api import iam_tokens, tokens
from oan_auth_service.api.iam_users import is_delegated_user
from oan_auth_service.api.router import prefixed
from oan_auth_service.api.utils import (
	PasswordChangeRequired,
	SafeEmail,
	UserNotActive,
	assemble_phone_number,
	check_rate_limit,
	error_response,
	handle_api_errors,
	incr_counter,
	parse_multi_value,
	split_phone_number,
	success_response,
	validate_mobile,
	validate_password_complexity,
	validate_request,
	validate_temporary_password,
)
from oan_auth_service.config import settings
from oan_auth_service.setup.install import LOGIN_EMAIL_FIELD, MUST_CHANGE_PASSWORD_FIELD

REFRESH_TOKEN_DOCTYPE = "OAN User Refresh Token"

# A precomputed hash of a value no password can equal, verified against on the
# user-not-found path so that path costs the same as the wrong-password path.
# See login() for why. Computed once at import: doing it per call would
# add the cost of *hashing* on top of the cost of verifying, making the miss
# path measurably slower than the hit path and reopening the oracle in the
# opposite direction.
_DUMMY_PASSWORD_HASH = passlibctx.hash("oan-auth-service:not-a-real-password:8f3c1d5e")


# The handles a person may type at login, in the order they are tried, each
# paired with the User field it resolves against. A list rather than an if-chain
# because this set grows: Frappe's own issue #26189 lists external login
# providers as the next case, and adding one should be a row here.
#
# `name` is first and is the synthetic id itself — service-to-service callers
# and anything holding a JWT `sub` already have it, so they resolve without
# touching the other lookups.
LOGIN_HANDLE_FIELDS = ("name", LOGIN_EMAIL_FIELD, "mobile_no")


def _resolve_login_identifier(usr: str) -> str | None:
	"""Map whatever the caller typed onto the canonical `User.name`, or None.

	Accounts are keyed by an opaque synthetic address that is never shown to the
	account holder, so with the sole exception of internal callers the string a
	person types at login is not the primary key and has to be looked up.

	Resolution lives here rather than in Frappe's `allow_login_using_mobile_number`
	/ `allow_login_using_user_name` system settings on purpose. Those are
	site-wide and would also change desk login, and the username one is actively
	unsafe on this schema: `User.validate_username` fills a blank username in
	from `first_name` (user/user.py:744) and silently blanks it on collision
	(user.py:753-758), so enabling it would make every account answer to its
	owner's first name.

	Ambiguity fails closed. `oan_login_email` and `mobile_no` are both unique at
	the database level, so two matches should be impossible — but a lookup that
	silently took the first row would turn any future loss of that guarantee, to
	a bad migration or a hand-edit, into an account-takeover path rather than an
	error. Two rows is a bug, and it is reported as one.

	Accounts provisioned by IAM-delegated login resolve to None, exactly like an
	unknown identifier. Every password flow (login, reset, temporary password)
	starts here, so this is the one place that keeps those accounts passwordless:
	a password set through a reset mail would be a way in that outlives the
	person's removal from the identity provider.
	"""
	for fieldname in LOGIN_HANDLE_FIELDS:
		matches = frappe.get_all("User", filters={fieldname: usr}, pluck="name", limit=2)

		if len(matches) == 1:
			return None if is_delegated_user(matches[0]) else matches[0]

		if len(matches) > 1:
			frappe.logger().error(
				f"Ambiguous login identifier: {len(matches)} users share a value on User.{fieldname}. "
				"Refusing to resolve."
			)
			return None

	return None


def set_login_email(user: str, email: str | None) -> None:
	"""Change the address an account signs in with, in both places it is stored.

	The address lives twice: `User.oan_login_email`, which is authoritative and
	the only thing `_resolve_login_identifier` reads, and `Contact Email`, which
	exists so the rest of Frappe and any ERPNext-shaped integration can find it
	as ordinary contact data. Two writable homes for one value drift the moment
	either is updated alone — a user who changed their contact email would find
	their login unchanged, with nothing to flag the mismatch.

	So there is one function, and it is this one. Not routed: who may change
	an account's login handle is a policy question, and the answer belongs to the
	consuming app rather than to the auth service.
	"""
	email = str(email).strip().lower() if email else None

	frappe.db.set_value("User", user, LOGIN_EMAIL_FIELD, email)

	contact = frappe.db.get_value("Contact", {"user": user}, "name")
	if not contact:
		return

	contact_doc = frappe.get_doc("Contact", contact)
	contact_doc.set("email_ids", [{"email_id": email, "is_primary": 1}] if email else [])
	contact_doc.save(ignore_permissions=True)


def _narrow_to_scope(roles: list[str], requested: str | list[str] | None) -> list[str] | None:
	"""Resolve a client-requested scope against the roles the server resolved.

	This is the only safe reading of "pass the role at login". The request can
	name a subset of what the user already holds, and the token records that it
	was minted for that purpose. It can never add a role: every name is checked
	against the server-resolved set, and anything not held is rejected outright
	rather than quietly dropped, so a client asking for something it cannot have
	learns that instead of receiving a token that silently does less.

	IMPORTANT — what this does not do. The scope narrows the `scope` claim, which
	consumers can branch on. It does NOT narrow Frappe's own DocPerm layer:
	`frappe.set_user()` re-derives the full role set from
	`frappe.cache.hget("roles", ...)`, and overriding that cache is process-wide
	shared state that would leak across requests. A scoped token is therefore a
	statement of intent that consumer code can enforce, not a capability
	reduction enforced by the framework. Treat it as defence in depth.
	"""
	if not requested:
		return None

	if isinstance(requested, str):
		requested = [r.strip() for r in requested.split(",") if r.strip()]

	held = set(roles)
	unheld = [r for r in requested if r not in held]

	if unheld:
		# Deliberately reported only to an already-authenticated caller, so this
		# leaks nothing to an unauthenticated attacker.
		frappe.throw(
			_("Requested scope includes roles you do not hold: {0}").format(", ".join(sorted(unheld))),
			frappe.PermissionError,
		)

	return sorted(set(requested))


def _issue_token_pair(user: str, remember_me: bool, scope: list[str] | None = None) -> dict:
	"""Mint an access/refresh pair and persist the refresh token's hash."""
	roles = tokens.resolve_roles(user)
	access_token, expires_in = tokens.issue_access_token(user, roles, scope=scope)

	refresh_token = tokens.generate_refresh_token()
	refresh_ttl = settings.refresh_token_ttl(remember_me)

	frappe.get_doc(
		{
			"doctype": REFRESH_TOKEN_DOCTYPE,
			"user": user,
			"token_hash": tokens.hash_refresh_token(refresh_token),
			"expires_at": frappe.utils.add_to_date(frappe.utils.now_datetime(), seconds=refresh_ttl),
			"remember_me": cint(remember_me),
		}
	).insert(ignore_permissions=True)

	return {
		"access_token": access_token,
		"refresh_token": refresh_token,
		"token_type": "Bearer",
		"expires_in": expires_in,
		"user": user,
		"roles": roles,
		"scope": scope,
	}


class LoginSchema(BaseModel):
	usr: str = Field(..., min_length=1, title=N_("Email or username"))
	pwd: str = Field(..., min_length=1, title=N_("Password"))
	remember_me: bool = False
	scope: str | list[str] | None = None


class RegisterUserSchema(BaseModel):
	model_config = {"extra": "allow"}

	email: SafeEmail | None = None
	password: str = Field(..., min_length=8, max_length=128)
	full_name: str = Field(..., min_length=1, max_length=140)
	phone_number: str | None = Field(
		default=None,
		description="Phone number. Can be full international E.164 format (e.g. +251911223344) or national subscriber digits when country_code is provided.",
	)
	country_code: str | None = Field(
		default=None,
		description="Optional country dialing code (e.g. +251, +91). When provided, phone_number is treated as national digits.",
	)
	role: str | None = None
	roles: list[str] | str | None = None

	@field_validator("password")
	@classmethod
	def validate_password(cls, v: str) -> str:
		return validate_password_complexity(v)


class SetInitialPasswordSchema(BaseModel):
	usr: str = Field(..., min_length=1, title=N_("Email or username"))
	current_password: str = Field(..., min_length=1)
	new_password: str = Field(..., min_length=8, max_length=128)

	@field_validator("new_password")
	@classmethod
	def validate_password(cls, v: str) -> str:
		return validate_password_complexity(v)


class _SessionCredentialSchema(BaseModel):
	"""Exactly one credential naming the session: ours, or an IAM one.

	`refresh_token` is this app's opaque refresh token. `access_token` is an IAM
	access token, expired or not: its unverified `iss` picks the login option
	whose IAM owns the session. It travels in the body, not as Bearer: the
	middleware validates a Bearer token even on these guest routes, and an
	expired one would be refused before reaching them.
	"""

	refresh_token: str | None = Field(
		default=None, min_length=1, max_length=512, description="This app's refresh token."
	)
	access_token: str | None = Field(
		default=None,
		min_length=1,
		max_length=8192,
		description="An IAM access token, expired or not. Its issuer picks the IAM; forward that IAM's cookies.",
	)

	@model_validator(mode="after")
	def exactly_one_credential(self):
		if bool(self.refresh_token) == bool(self.access_token):
			raise ValueError("Provide either `refresh_token` or `access_token`, not both.")
		return self


class RefreshTokenSchema(_SessionCredentialSchema):
	pass


class LogoutSchema(_SessionCredentialSchema):
	pass


class IAMLoginSchema(BaseModel):
	key: str | None = Field(
		default=None,
		max_length=64,
		description="Key of an enabled login option, e.g. `staff`. Optional if only one IAM service is enabled.",
	)
	return_url: str = Field(
		...,
		min_length=1,
		max_length=2048,
		title=N_("Return URL"),
		description="Absolute URL IAM sends the browser to after login. Its origin must be one of the login option's return origins.",
	)


class ForgotPasswordSchema(BaseModel):
	usr: str = Field(..., min_length=1, title=N_("Email or username"))


class ResetPasswordSchema(BaseModel):
	"""Completion of a reset over either channel.

	`key` arrives from an emailed link; `usr` + `otp` from an SMS code. One
	endpoint serves both because the caller should not have to know which channel
	their account was given — `forgot_password` decided that, from what the
	account actually has.
	"""

	key: str | None = None
	usr: str | None = Field(None, title=N_("Email or username"))
	otp: str | None = Field(None, title=N_("OTP"))
	new_password: str = Field(..., min_length=8, max_length=128)

	@field_validator("new_password")
	@classmethod
	def validate_password(cls, v: str) -> str:
		return validate_password_complexity(v)

	@model_validator(mode="after")
	def exactly_one_channel(self):
		"""Reject a request that proves itself twice, or not at all.

		Accepting both would mean deciding which one wins, and the safe answer is
		that a request carrying a valid key *and* a wrong OTP is malformed rather
		than authorised.
		"""
		has_key = bool(self.key)
		has_otp = bool(self.usr and self.otp)

		if has_key == has_otp:
			raise ValueError(
				"Provide either `key` (from the emailed link) or both `usr` and `otp` "
				"(from the SMS code), but not both."
			)

		return self


def create_account(
	full_name: str,
	email: str | None = None,
	phone_number: str | None = None,
	country_code: str | None = None,
	roles: list[str] | None = None,
	password: str | None = None,
	role: str | None = None,
	hook_kwargs: dict | None = None,
):
	"""Create a User under a synthetic id, its Contact, and broadcast `on_user_registered`.

	The one place an account is created, shared by self-registration and admin
	onboarding. Role *policy* (who may assign what) is the caller's; this only
	checks that every role exists. `password` may be None, in which case the
	account cannot sign in until one is set. The caller commits.
	"""
	roles = list(roles or [])
	for r in roles:
		if not frappe.db.exists("Role", r):
			frappe.throw(_("Role '{0}' does not exist").format(r), frappe.ValidationError)

	if phone_number:
		assembled = assemble_phone_number(phone_number, country_code=country_code)
		phone_number = validate_mobile(assembled)
	else:
		phone_number = None

	if email and str(email).strip():
		# Lowercased because this is a login handle and the resolver matches it
		# exactly. Frappe normalises the case of `User.email` in `autoname`
		# (user/user.py:196); nothing normalises a custom field, so it is done
		# here — otherwise "A@b.com" and "a@b.com" become two accounts that both
		# satisfy the unique index and neither of which the owner can predict.
		email = str(email).strip().lower()
		if (
			frappe.db.exists("User", {LOGIN_EMAIL_FIELD: email})
			or frappe.db.exists("Contact Email", {"email_id": email})
			or frappe.db.exists("User", email)
		):
			frappe.throw(_("A user with this email address already exists."), frappe.ValidationError)
	else:
		email = None

	if phone_number:
		if frappe.db.exists("User", {"mobile_no": phone_number}) or frappe.db.exists(
			"Contact Phone", {"phone": phone_number}
		):
			frappe.throw(_("A user with this phone number already exists."), frappe.ValidationError)

	first_name, _sep, last_name = full_name.strip().partition(" ")

	name = f"{frappe.generate_hash(length=16)}@id.openagrinet.internal"
	while frappe.db.exists("User", name):
		name = f"{frappe.generate_hash(length=16)}@id.openagrinet.internal"

	user_doc = frappe.get_doc(
		{
			"doctype": "User",
			# Forces `name` to the synthetic id: User.autoname copies `email` into
			# `name` on insert (user/user.py:197). The real address goes to
			# LOGIN_EMAIL_FIELD instead, because `validate` reassigns
			# `self.email = self.name` on every save (user/user.py:222) and would
			# overwrite anything else stored here.
			"email": name,
			LOGIN_EMAIL_FIELD: email,
			"first_name": first_name,
			"last_name": last_name,
			"mobile_no": phone_number if phone_number else None,
			"send_welcome_email": 0,
			"enabled": 1,
			"new_password": password,
			"roles": [{"role": r} for r in roles],
		}
	)
	user_doc.insert(ignore_permissions=True)

	if email or phone_number:
		contact_doc = frappe.get_doc(
			{
				"doctype": "Contact",
				"first_name": first_name,
				"last_name": last_name,
				"user": user_doc.name,
				"email_ids": [{"email_id": email, "is_primary": 1}] if email else [],
				"phone_nos": (
					[{"phone": phone_number, "is_primary_mobile_no": 1, "is_primary_phone": 1}]
					if phone_number
					else []
				),
				"links": [{"link_doctype": "User", "link_name": user_doc.name}],
			}
		)
		contact_doc.insert(ignore_permissions=True)

	# Broadcast on_user_registered so consuming apps can create and link their own
	# domain records. Every subscriber is called on every registration — the auth
	# service does not know which roles map to which doctypes, so each handler is
	# responsible for checking `roles` and returning early if it isn't concerned.
	#
	# Failures deliberately propagate: handle_api_errors rolls the transaction back,
	# so a handler that cannot create its record also undoes the User insert. A
	# registration that half-succeeded — an account with a role but no linked
	# record, and a token pair already in the caller's hands — is worse than one
	# that visibly failed and can be retried.
	hook_kwargs = dict(hook_kwargs or {})
	if phone_number:
		hook_kwargs["phone_number"] = phone_number
	for hook_path in frappe.get_hooks("on_user_registered"):
		try:
			fn = frappe.get_attr(hook_path)
			fn(user_doc=user_doc, role=role, roles=roles, **hook_kwargs)
		except Exception:
			frappe.logger().error(f"on_user_registered hook failed, aborting account creation: {hook_path}")
			raise

	return user_doc


route = prefixed("/api/v1/auth")


@route(
	"/login",
	auth="public",
	summary="Login and obtain token pair",
	description="Authenticate with user credentials (email, phone number, or username) and password to receive an access token and single-use refresh token.",
)
@validate_request(LoginSchema)
@handle_api_errors
@rate_limit(limit=30, seconds=60)
def login(usr: str, pwd: str, remember_me: bool = False, scope: str | list[str] | None = None):
	"""Authenticate and issue an access token plus a refresh token.

	`scope` is optional and may only narrow — see `_narrow_to_scope`. Roles are
	always resolved server-side from the authenticated user; nothing the caller
	sends can widen them.
	"""
	from frappe.auth import LoginManager

	user = _resolve_login_identifier(usr)

	if user is None:
		# Frappe returns early for an unknown user and skips the slow pbkdf2
		# verify, so "no such account" would answer measurably faster than "wrong
		# password". Burning one dummy verify closes that enumeration oracle.
		try:
			passlibctx.verify("", _DUMMY_PASSWORD_HASH)
		except Exception:
			# Timing hygiene, not a control: still answer 401, never 500.
			pass
		raise frappe.AuthenticationError(_("Invalid login credentials"))

	# LoginManager.authenticate() owns lockout, the disabled-user check and 2FA.
	# __new__ skips __init__, which would start a desk session and set a cookie.
	login_manager = LoginManager.__new__(LoginManager)
	try:
		login_manager.authenticate(user=user, pwd=pwd)
	except frappe.AuthenticationError:
		_refuse_inactive_user(user)
		raise
	user = login_manager.user

	# After authenticate(), never before: a wrong password must still answer 401, or
	# this response would tell an anonymous caller which accounts hold a temporary
	# password. Reaching here means the credentials were right, so it is safe to say
	# what is wrong with the account. The apps' checks go first: a user an app refuses
	# (for example, one whose bank is suspended) gains nothing by changing the password.
	run_password_login_hooks(user)
	_refuse_temporary_password(user)

	roles = tokens.resolve_roles(user)
	narrowed = _narrow_to_scope(roles, scope)

	pair = _issue_token_pair(user, remember_me=cint(remember_me), scope=narrowed)

	# Explicit commit to immediately persist token hash before returning
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(data=pair)


@route(
	"/register",
	auth="public",
	summary="Register a new user account",
	description="Register a new user account with password, full name, and either email or phone_number. When country_code is omitted, phone_number must be in full E.164 format (e.g. +251911223344). When country_code is provided (e.g. +251), phone_number is treated as the national subscriber number.",
)
@validate_request(RegisterUserSchema)
@handle_api_errors
@rate_limit(limit=10, seconds=3600)
def register_user(
	password: str,
	full_name: str,
	email: str | None = None,
	phone_number: str | None = None,
	country_code: str | None = None,
	role: str | None = None,
	roles: list[str] | str | None = None,
	**kwargs,
):
	"""Create a User and its role assignment and trigger registered hooks.

	No tokens are issued: registering proves nothing about who owns the email or
	phone number, so the caller must sign in (and, once verification exists,
	verify) before holding a session.

	- Guest callers can self-assign roles listed in `jwt_self_registerable_roles` in site_config.json.
	- If no role is requested, `jwt_default_registration_role` is assigned (if configured).
	- Authenticated administrators (e.g. System Manager) can assign any valid role.
	- Broadcasts `on_user_registered` hooks for consuming apps to initialize and link domain DocTypes.
	"""
	# Combine singular `role` or `roles` list/string
	raw_roles = []
	if role:
		raw_roles.append(role)
	if roles:
		raw_roles.extend(parse_multi_value(roles))

	requested_roles = parse_multi_value(raw_roles)

	is_admin_caller = frappe.session.user != "Guest" and "System Manager" in frappe.get_roles(
		frappe.session.user
	)

	if not requested_roles:
		default_role = frappe.conf.get("jwt_default_registration_role")
		if default_role:
			requested_roles = [default_role]
	elif not is_admin_caller:
		# Enforce self-registration whitelist for non-admin / guest callers
		allowed_roles = settings.self_registerable_roles()
		if not allowed_roles:
			frappe.throw(
				_("Role assignment is not allowed during public registration."), frappe.PermissionError
			)
		unallowed = [r for r in requested_roles if r not in allowed_roles]
		if unallowed:
			frappe.throw(
				_("The following roles cannot be self-assigned: {0}").format(", ".join(sorted(unallowed))),
				frappe.PermissionError,
			)

	user_doc = create_account(
		full_name=full_name,
		email=email,
		phone_number=phone_number,
		country_code=country_code,
		roles=requested_roles,
		password=password,
		role=role,
		hook_kwargs={k: v for k, v in kwargs.items() if k not in ("cmd", "phone", "country_code")},
	)

	# Explicit commit to ensure the new user is persisted
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(
		data={"user": user_doc.name, "roles": tokens.resolve_roles(user_doc.name)},
		message="User registered successfully",
	)


@route(
	"/refresh",
	auth="public",
	summary="Refresh a session",
	description="Send exactly one credential. `refresh_token` (this app's session): exchanged for a new access token and rotated refresh token. `access_token` (an IAM session, expired token accepted): its issuer picks the IAM, which refreshes from the forwarded IAM cookies (`<cookie_prefix>X-Access-Token`, `X-ID-Token`, `X-Session-Id`); relay every `Set-Cookie` of the response to the browser unchanged, they carry the new tokens. The IAM answer is `refreshed: true` when a new access token was issued, `false` when the current one is still valid. Session over: 401, log the user out. IAM unreachable: 503, keep the session and retry.",
)
@validate_request(RefreshTokenSchema)
@handle_api_errors
def refresh(refresh_token: str | None = None, access_token: str | None = None):
	"""Refresh this app's session or, by the token's issuer, an IAM session.

	Our refresh token is single-use: the row backing it is deleted whether the
	exchange succeeds or fails, so a replayed token cannot mint a second pair.
	"""
	if access_token:
		check_rate_limit(f"oan_auth:iam_refresh:{frappe.local.request_ip}", limit=60, window=60)
		return _iam_refresh(_iam_service_for_session(access_token))
	if not refresh_token:
		raise frappe.AuthenticationError(_("Invalid refresh token"))

	token_hash = tokens.hash_refresh_token(refresh_token)

	row = frappe.db.get_value(
		REFRESH_TOKEN_DOCTYPE,
		{"token_hash": token_hash},
		["name", "user", "expires_at", "remember_me"],
		as_dict=True,
		# Row lock: a concurrent exchange of the same token waits here, then finds
		# the row gone after the first commits, instead of also minting a pair.
		for_update=True,
	)

	if not row:
		raise frappe.AuthenticationError(_("Invalid refresh token"))

	# Deleted before any validity decision. Rotation has to be unconditional: if
	# the row survived a rejected exchange, a stolen token could be retried, and
	# if it survived a successful one, the old token would remain live alongside
	# its replacement.
	frappe.delete_doc(
		REFRESH_TOKEN_DOCTYPE, row.name, ignore_permissions=True, force=True, delete_permanently=True
	)
	# Unconditionally commit deletion to prevent replay attacks
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit

	if frappe.utils.get_datetime(row.expires_at) < frappe.utils.now_datetime():
		raise frappe.AuthenticationError(_("Invalid refresh token"))

	if not frappe.db.get_value("User", row.user, "enabled"):
		# A user disabled since the token was issued. Caught here because this is
		# the only point in a session's life where storage is consulted at all.
		raise frappe.AuthenticationError(_("Invalid refresh token"))

	# A temporary password was issued after this token was. `issue_temporary_password`
	# already deleted the tokens it knew of; this covers one minted in the gap, so a
	# session cannot outlive the credential it was opened with.
	_refuse_temporary_password(row.user)

	# Roles are re-resolved from the database on every refresh, which is what
	# bounds the staleness of the roles claim to one access-token TTL.
	pair = _issue_token_pair(row.user, remember_me=cint(row.remember_me))

	# Explicit commit to persist newly rotated token pair
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(data=pair)


@route(
	"/logout",
	auth="public",
	summary="End a session",
	description="Send exactly one credential. `refresh_token` (this app's session): revoked; access tokens expire on their own. `access_token` (an IAM session, expired token accepted): its issuer picks the IAM; forward that IAM's cookies (`<cookie_prefix>X-Access-Token`, `X-ID-Token`, `X-Session-Id`) and relay every `Set-Cookie` of the response, they clear IAM's cookies. `provider_logout: true` means the identity provider session was ended too; otherwise, when `logout_url` is present, send the browser there to end it.",
)
@validate_request(LogoutSchema)
@handle_api_errors
def logout(refresh_token: str | None = None, access_token: str | None = None):
	"""Revoke our refresh token or, by the token's issuer, end an IAM session."""
	if access_token:
		check_rate_limit(f"oan_auth:iam_logout:{frappe.local.request_ip}", limit=30, window=60)
		return _iam_logout(_iam_service_for_session(access_token))
	if not refresh_token:
		return success_response(data={"revoked": False})

	token_hash = tokens.hash_refresh_token(refresh_token)
	name = frappe.db.get_value(REFRESH_TOKEN_DOCTYPE, {"token_hash": token_hash}, "name")

	if name:
		frappe.delete_doc(
			REFRESH_TOKEN_DOCTYPE, name, ignore_permissions=True, force=True, delete_permanently=True
		)
		# Explicit commit to ensure revoked token cannot be re-used
		frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit

	# Reports success either way. Whether a given token string was live is not
	# something an unauthenticated caller should be able to probe for.
	return success_response(data={"revoked": True})


# What LoginManager.fail() leaves in frappe.local.response["message"] when the
# password matched but the account is disabled. Frappe checks the password first,
# then lockout, and only then this, so seeing it means the credentials were right.
_FRAPPE_USER_DISABLED = "User disabled or missing"


def _refuse_inactive_user(user: str) -> None:
	"""Raise `UserNotActive` if authenticate() just refused `user` only because it is disabled.

	If a password-login hook refuses the user first, its `LoginRefused` is raised
	instead. Called from login() when authenticate() fails. A wrong password, a locked
	account or an unknown account fails earlier in authenticate() with another
	reason, so it returns here and login() re-raises the plain 401.
	"""
	if frappe.local.response.get("message") != _FRAPPE_USER_DISABLED:
		return
	# Also check the flag itself, so a change in Frappe's wording can only turn
	# this off, never return the code for an account that is enabled.
	if frappe.db.get_value("User", user, "enabled"):
		return
	# An app's reason is more specific than "disabled": a consuming app may disable
	# an account because of something it owns (a suspended bank), and its hook names that.
	run_password_login_hooks(user)
	raise UserNotActive(_("User is not in active status."))


PASSWORD_LOGIN_HOOK = "oan_auth_on_password_login"


def run_password_login_hooks(user: str) -> None:
	"""Call every `oan_auth_on_password_login` hook, in app install order.

	Hook contract:
	    def on_password_login(user: str) -> None:
	        # Raise LoginRefused(message, code) to refuse the login with the app's own code.

	login() calls this only once the password has been verified (on success, and
	when Frappe refused the account only because it is disabled), so a hook may
	say what is wrong with the account without telling an anonymous caller which
	accounts exist. Every exception propagates: a broken hook refuses the login
	(handle_api_errors answers 500 and logs the traceback), it never lets the user
	in without the check it exists for, as `oan_auth_on_delegated_login` does.
	"""
	for hook_path in frappe.get_hooks(PASSWORD_LOGIN_HOOK):
		frappe.get_attr(hook_path)(user=user)


def _refuse_temporary_password(user: str) -> None:
	"""Raise `PasswordChangeRequired` if `user` still holds an admin-issued password."""
	if frappe.db.get_value("User", user, MUST_CHANGE_PASSWORD_FIELD):
		raise PasswordChangeRequired(_("You must set your own password before signing in."))


def issue_temporary_password(user: str, password: str) -> None:
	"""Give `user` a password somebody else chose, and require them to replace it.

	The one place a temporary password is written, used both when an admin creates
	an account and when they reissue one after a forgotten password. Not
	routed: it sets the password of whatever `user` names, so who may call it
	on whom is the caller's decision. A consuming app must check that its caller may
	manage this particular account before calling it.

	The account can authenticate with the password but cannot open a session until
	`set_initial_password` replaces it, so whoever typed it gains nothing lasting.
	Any session the account already holds ends here: the refresh tokens are deleted,
	the request middleware refuses access tokens for a flagged user, and Frappe's own
	sessions are cleared. When the reason for a reissue is a suspected compromise,
	"new password" has to mean "cut off the old session" too.

	The caller commits.
	"""
	from frappe.utils.password import update_password

	if is_delegated_user(user):
		frappe.throw(_("This account signs in through IAM and cannot hold a password."))

	validate_temporary_password(password)

	update_password(user=user, pwd=password, logout_all_sessions=True)
	frappe.db.set_value("User", user, MUST_CHANGE_PASSWORD_FIELD, 1, update_modified=False)
	revoke_all_for_user(user)


@route(
	"/password/initial",
	auth="public",
	summary="Replace a temporary password",
	description="Replace an admin-issued temporary password with one only the account holder knows. The temporary password proves identity; no token is needed or issued. Sign in with the new password afterwards.",
)
@validate_request(SetInitialPasswordSchema)
@handle_api_errors
@rate_limit(limit=10, seconds=300)
def set_initial_password(usr: str, current_password: str, new_password: str):
	"""Rotate a temporary password into one only the account holder knows.

	Guest-reachable by necessity: login refuses to mint a token while the flag is
	set, so the caller has nothing to authorise this with except the temporary
	password itself, which is re-verified here exactly as login would verify it.
	It goes through the same `LoginManager.authenticate`, so guessing at it trips
	the same account lockout as guessing at login.

	Every refusal is the same "Invalid login credentials". An unknown account, a
	wrong password and an account that is not holding a temporary password are
	indistinguishable, which keeps an anonymous caller from learning which accounts
	exist or which are sitting on a temporary password. It also keeps this from
	being an unauthenticated change-password endpoint for every account on the site.
	"""
	from frappe.auth import LoginManager
	from frappe.utils.password import update_password

	user = _resolve_login_identifier(usr)

	if user is None:
		# Same timing as a wrong password: see login().
		try:
			passlibctx.verify("", _DUMMY_PASSWORD_HASH)
		except Exception:
			pass
		raise frappe.AuthenticationError(_("Invalid login credentials"))

	login_manager = LoginManager.__new__(LoginManager)
	login_manager.authenticate(user=user, pwd=current_password)
	user = login_manager.user

	if not frappe.db.get_value("User", user, MUST_CHANGE_PASSWORD_FIELD):
		raise frappe.AuthenticationError(_("Invalid login credentials"))

	if new_password == current_password:
		frappe.throw(_("Choose a password different from the temporary one."), frappe.ValidationError)

	update_password(user=user, pwd=new_password, logout_all_sessions=True)
	frappe.db.set_value("User", user, MUST_CHANGE_PASSWORD_FIELD, 0, update_modified=False)
	# Nothing should hold a refresh token for an account that could not sign in, but
	# clear any that predate the flag rather than leave a live session behind.
	revoke_all_for_user(user)

	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(message=_("Password set. Please sign in with your new password."))


def revoke_all_for_user(user: str) -> int:
	"""Delete every refresh token held by `user`. Returns the number removed.

	Not routed: this is the primitive behind "log out everywhere" and
	behind a consumer's own response to a compromise, and the policy for when
	either fires belongs to the consumer.
	"""
	names = frappe.get_all(REFRESH_TOKEN_DOCTYPE, filters={"user": user}, pluck="name")

	for name in names:
		frappe.delete_doc(
			REFRESH_TOKEN_DOCTYPE, name, ignore_permissions=True, force=True, delete_permanently=True
		)

	return len(names)


def on_logout(login_manager):
	"""Registered as Frappe's `on_logout` hook.

	Without this, a desk logout ends the session cookie but leaves every refresh
	token live for its full lifetime — a user who believes they logged out has
	not, from this service's point of view.
	"""
	user = getattr(login_manager, "user", None)
	if user and user != "Guest":
		revoke_all_for_user(user)


def _otp_cache_key(user: str) -> str:
	return f"oan_auth:pwreset_otp:{user}"


def _otp_attempts_cache_key(user: str) -> str:
	return f"oan_auth:pwreset_otp_attempts:{user}"


def _otp_issued_cache_key(user: str) -> str:
	return f"oan_auth:pwreset_otp_issued:{user}"


def _sms_gateway_configured() -> bool:
	"""Whether an SMS actually has somewhere to go.

	Worth checking because `_send_sms` does not fail when it has nowhere to send:
	with no gateway URL it calls `msgprint` and returns normally
	(sms_settings.py:112). Left unguarded, a phone-only reset would report
	success to the caller, record nothing, and deliver nothing — the user would
	wait for a code that was never sent.
	"""
	if frappe.get_hooks("send_sms"):
		return True

	return bool(frappe.db.get_single_value("SMS Settings", "sms_gateway_url"))


def _deliver_reset_by_sms(user: str, mobile_no: str) -> None:
	"""Generate a numeric reset code and text it to the account's phone."""
	from frappe.core.doctype.sms_settings.sms_settings import _send_sms

	if not _sms_gateway_configured():
		# Logged, not raised. The caller must not learn that this account was the
		# phone-only kind, and must not be able to tell a misconfigured site from
		# an address that has no account — both of which a distinct error here
		# would reveal.
		frappe.logger().error(
			"Password reset requested for a phone-only account but no SMS gateway is configured; "
			"no code was sent."
		)
		return

	# Silent when over the cap: raising would tell the caller this account exists
	# and has a phone. Counted per resolved user and never reset, unlike the
	# attempt counter below.
	if incr_counter(_otp_issued_cache_key(user), 86400) > settings.password_reset_otp_max_issued_per_day():
		return

	otp = "".join(secrets.choice("0123456789") for _ in range(settings.password_reset_otp_length()))

	# Stored as a pbkdf2 hash rather than the raw code or a SHA-256 of it. Frappe
	# stores emailed reset keys as a plain SHA-256 (user/user.py:491), which is
	# fine for a 32-character random key but not for a six-digit one: anyone
	# reading a Redis dump could enumerate the whole 10^6 keyspace against a fast
	# hash in milliseconds.
	frappe.cache.set_value(
		_otp_cache_key(user),
		passlibctx.hash(otp),
		expires_in_sec=settings.password_reset_otp_ttl(),
	)
	# Cleared so a fresh code always gets its full allowance, rather than
	# inheriting the failed guesses spent against the code it replaced.
	frappe.cache.delete_value(_otp_attempts_cache_key(user))

	minutes = settings.password_reset_otp_ttl() // 60
	# Queued so a slow gateway cannot hold a worker or change the response time;
	# after commit so a rolled-back request never sends a code it did not store.
	frappe.enqueue(
		_send_sms,
		queue="short",
		enqueue_after_commit=True,
		receiver_list=[mobile_no],
		msg=_("{0} is your password reset code. It expires in {1} minutes.").format(otp, minutes),
		success_msg=False,
	)


def _deliver_reset_by_email(user_doc, login_email: str) -> None:
	"""Mail a reset link to the address the account actually signs in with.

	Frappe addresses this mail to `self.email` (user/user.py:578), which on this
	schema is always the synthetic `@id.openagrinet.internal` address — no
	mailbox exists behind it, so the link would be delivered nowhere.

	The recipient is redirected by assigning the real address to the in-memory
	document and letting Frappe send as it normally would. The alternative,
	taking the link from `_reset_password(send_email=False)` and calling
	`frappe.sendmail` directly, means restating the argument set that
	`send_login_mail` assembles (user/user.py:556-562) — `first_name`,
	`created_by` and the rest that `password_reset.html` renders — and losing the
	`reset_password_template` System Setting, which lets a site replace the mail
	with its own Email Template (user/user.py:510). Both would be silently wrong:
	a missing arg renders as a blank, not an error.

	Nothing persists. `_reset_password` writes the key with `db_set`, which
	updates only that column, and this document is discarded afterwards — so the
	assignment below never reaches `tabUser.email`, where `validate` would
	overwrite it with `name` on the next save anyway (user/user.py:222).
	"""
	user_doc.email = login_email
	user_doc._reset_password(send_email=True)


@route(
	"/password/forgot",
	auth="public",
	summary="Initiate password recovery",
	description="Initiate password recovery for an account via email reset link or SMS OTP code.",
)
@route(
	"/forgot-password",
	auth="public",
	summary="Initiate password recovery (deprecated alias)",
	description="Deprecated alias of POST /api/v1/auth/password/forgot, kept until clients move to the new path.",
)
@validate_request(ForgotPasswordSchema)
@handle_api_errors
# Limited on the caller (IP) against enumeration, and on the raw `usr` input
# against flooding one victim. Neither does a lookup, so existing and unknown
# accounts are limited identically.
@rate_limit(limit=10, seconds=3600)
@rate_limit(key="usr", limit=3, seconds=3600, ip_based=False)
def forgot_password(usr: str):
	"""Start a reset over whichever channel the account actually has.

	One endpoint, two deliveries. An account with a login email gets a link; a
	phone-only account gets a numeric code by SMS, because on this schema the
	link would otherwise be mailed to a synthetic address with no mailbox behind
	it. The caller does not choose, and is not told which happened: the client
	knows which kind of identifier its user typed, so it can show the right next
	screen without the server confirming that an account exists.

	Every path returns the same message and the same status. Frappe's own
	`reset_password` is careful about this (user/user.py:1150-1152) and so is
	this: an unknown identifier, a disabled account, a site with no SMS gateway
	and a successful send are indistinguishable *in the response*.

	They are not indistinguishable in timing, and this deliberately does not try
	to be. The three paths cost wildly different amounts — a synchronous
	`sendmail`, a pbkdf2 hash, an immediate return — and flattening that would
	mean padding every request to the slowest one, which hands an attacker a
	cheap way to tie up workers. The rate limit on this endpoint is the control that makes
	the remaining timing signal impractical to harvest; it is not zero, and
	should not be described as such.
	"""
	user = _resolve_login_identifier(usr)

	if user:
		login_email, mobile_no, enabled = frappe.db.get_value(
			"User", user, [LOGIN_EMAIL_FIELD, "mobile_no", "enabled"]
		)

		if enabled:
			if login_email:
				_deliver_reset_by_email(frappe.get_doc("User", user), login_email)
			elif mobile_no:
				_deliver_reset_by_sms(user, mobile_no)

		# Explicit commit to ensure the reset key and any queued mail are stored
		frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit

	return success_response(message=_("If that account exists, reset instructions have been sent."))


def _verify_password_reset_otp(user: str, otp: str) -> bool:
	"""Check a submitted code, spending one of its allowed attempts.

	The code is destroyed on success and on exhausting the attempt budget, so a
	given code can be used once and guessed at only a bounded number of times.
	Burning it at the cap rather than merely refusing the attempt is what stops
	an attacker from working through the keyspace: without it, six digits and an
	unlimited retry loop is not a control at all.
	"""
	# `expires=True` on both reads. Without it `get_value` memoises into
	# frappe.local (redis_wrapper.py:79-85), and for a key that is meant to
	# expire that means a long-running request could still be served a code
	# Redis has already dropped.
	stored = frappe.cache.get_value(_otp_cache_key(user), expires=True)
	if not stored:
		return False

	# Atomic increment, recorded before the comparison: concurrent guesses each
	# get a distinct count, and a guess still counts if verification raises or
	# the request dies partway through.
	attempts = incr_counter(_otp_attempts_cache_key(user), settings.password_reset_otp_ttl())
	if attempts > settings.password_reset_otp_max_attempts():
		frappe.cache.delete_value(_otp_cache_key(user))
		frappe.cache.delete_value(_otp_attempts_cache_key(user))
		return False

	if not passlibctx.verify(otp, stored):
		return False

	frappe.cache.delete_value(_otp_cache_key(user))
	frappe.cache.delete_value(_otp_attempts_cache_key(user))
	return True


def _mint_reset_key(user: str) -> str:
	"""Issue a reset key for someone who has already proved themselves by OTP.

	Converges the SMS path onto the emailed-link path instead of writing the
	password directly. Both channels then run the same `update_password` and get
	the same bookkeeping — strength test, `logout_on_password_reset` handling,
	`last_password_reset_date`, key clearing — rather than a second
	implementation that would drift the first time Frappe changed any of it.

	Mirrors `User._reset_password` (user/user.py:490-493): the column stores a
	SHA-256 of the key, and the expiry check reads
	`last_reset_password_key_generated_on`, so both are written here too.
	"""
	from frappe.utils.data import sha256_hash

	key = frappe.generate_hash()

	frappe.db.set_value(
		"User",
		user,
		{
			"reset_password_key": sha256_hash(key),
			"last_reset_password_key_generated_on": frappe.utils.now_datetime(),
		},
		update_modified=False,
	)

	return key


@route(
	"/password/reset",
	auth="public",
	summary="Complete password reset",
	description="Complete password reset using either an emailed reset key or a phone SMS OTP code with a new password.",
)
@route(
	"/reset-password",
	auth="public",
	summary="Complete password reset (deprecated alias)",
	description="Deprecated alias of POST /api/v1/auth/password/reset, kept until clients move to the new path.",
)
@validate_request(ResetPasswordSchema)
@handle_api_errors
def reset_password(new_password: str, key: str | None = None, usr: str | None = None, otp: str | None = None):
	"""Complete a reset from either channel, and revoke live sessions.

	Takes the `key` from an emailed link, or `usr` plus the `otp` texted to a
	phone-only account. The schema guarantees exactly one of the two arrived. The
	OTP path exchanges a verified code for a freshly minted key and then follows
	the identical path, so there is only one place where a password is actually
	changed.
	"""
	from frappe.core.doctype.user.user import update_password as frappe_update_password
	from frappe.utils.data import sha256_hash

	if otp:
		check_rate_limit(f"oan_auth:pwreset_otp:{frappe.local.request_ip}", limit=20, window=3600)

		resolved = _resolve_login_identifier(usr)

		if not resolved or not _verify_password_reset_otp(resolved, otp):
			# One message for an unknown identifier, a wrong code, an expired code
			# and an exhausted one. Distinguishing them would tell an attacker
			# which half of the pair to keep working on.
			raise frappe.AuthenticationError(_("Invalid or expired reset code"))

		key = _mint_reset_key(resolved)

	# Resolved before the update, not after: update_password clears the key on
	# success, so looking it up afterwards would always miss and silently skip
	# the revocation below. The column stores a SHA-256 of the emailed key
	# (user.py:491), so the raw key has to be hashed to match it.
	user = frappe.db.get_value("User", {"reset_password_key": sha256_hash(key)}, "name")

	# A key for a delegated account can only come from outside this API (e.g. a
	# desk "reset password"); it must not become a local password anyway.
	if is_delegated_user(user):
		raise frappe.AuthenticationError(_("Invalid or expired reset code"))

	result = frappe_update_password(new_password=new_password, key=key)

	if user:
		# The reset key or SMS code went to the account holder, so the password just set is
		# theirs: it is no longer a temporary one, and the flag would otherwise lock them out
		# of a password they chose themselves.
		frappe.db.set_value("User", user, MUST_CHANGE_PASSWORD_FIELD, 0, update_modified=False)
		# A password change has to invalidate refresh tokens. Otherwise the reset
		# a user performs *because* they were compromised leaves the attacker's
		# session running — the exact scenario the reset was meant to end.
		revoke_all_for_user(user)
		# Explicit commit to ensure session revocation and password change are finalized
		frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit

	return success_response(message=result)


def collect_profiles(user_doc, roles: list[str]) -> dict:
	"""Broadcast `on_user_profile` and gather each app's profile under its namespace.

	A failing or malformed hook is logged and skipped, never fatal: one consuming
	app's bug should not hide the account from every other.
	"""
	profiles = {}
	for hook_path in frappe.get_hooks("on_user_profile"):
		try:
			res = frappe.get_attr(hook_path)(user_doc=user_doc, roles=roles)
			if isinstance(res, (tuple, list)) and len(res) == 2:
				namespace, profile_data = res
				if profile_data and isinstance(profile_data, dict):
					profiles[namespace] = profile_data
			elif res is not None:
				frappe.log_error(
					title=f"on_user_profile hook invalid return: {hook_path}",
					message=f"Expected (namespace, dict | None), got {type(res).__name__}: {res!r}",
				)
		except Exception:
			frappe.log_error(
				title=f"on_user_profile hook failed: {hook_path}",
				message=frappe.get_traceback(),
			)

	return profiles


def _session_login_option() -> dict:
	"""Which login option the request's token came through, and its IAM cookie prefix.

	Lets a UI pick up a session it did not start: someone signed in through
	another OpenG2P UI arrives with IAM cookies only. The middleware finds the
	option by the token's issuer; the UI stores what this returns as if the user
	had clicked that option's button. Our own tokens are the `local` option.
	"""
	key = getattr(frappe.local, "oan_auth_login_option", None)
	service = settings.iam_service(key) if key else None
	if service is None:
		return {"login_option": settings.LOCAL_LOGIN_KEY, "cookie_prefix": None}
	return {"login_option": service.key, "cookie_prefix": service.cookie_prefix}


@route(
	"/me",
	methods=("GET",),
	summary="Introspect current authenticated user",
	description="Introspect identity details, contact information, assigned roles, and app-specific profiles for the authenticated user.",
)
@handle_api_errors
def get_me():
	"""Introspect the current authenticated user and profiles.

	Protected by bearer token: callers must be authenticated.

	Broadcasts the `on_user_profile` hook across installed apps to collect
	app-specific profile attributes under namespaced keys: `data.profiles[namespace]`.

	Hook contract:
	    def hook_handler(user_doc, roles: list[str]) -> tuple[str, dict | None]:
	        # Must return (namespace: str, profile_data: dict | None)
	        return "my_namespace", {...}
	"""
	if not frappe.session.user or frappe.session.user == "Guest":
		raise frappe.AuthenticationError(_("Authentication required"))

	user_doc = frappe.get_doc("User", frappe.session.user)
	login_email = getattr(user_doc, LOGIN_EMAIL_FIELD, None)
	roles = tokens.resolve_roles(user_doc.name)
	phone_cc, phone_nat = split_phone_number(user_doc.mobile_no)

	data = {
		"user": user_doc.name,
		"first_name": user_doc.first_name,
		"last_name": user_doc.last_name,
		"login_email": login_email,
		"country_code": phone_cc,
		"phone_number": phone_nat,
		"birth_date": user_doc.birth_date.isoformat() if user_doc.birth_date else None,
		"gender": user_doc.gender or None,
		"roles": roles,
		**_session_login_option(),
	}

	profiles = collect_profiles(user_doc, roles)
	if profiles:
		data["profiles"] = profiles

	return success_response(data=data)


@route(
	"/keys",
	methods=("GET",),
	auth="public",
	summary="Public signing keys",
	description="Retrieve the RS256 public keys (JWKS) that verify access tokens, and the active kid.",
)
@handle_api_errors
def get_public_keys():
	"""Return the JWKS verifiers use, plus which kid currently signs."""
	from oan_auth_service.api import jwt_keys

	active_kid, _ = jwt_keys.get_signing_key()
	return success_response(
		data={
			"issuer": settings.issuer(),
			"algorithm": jwt_keys.ALGORITHM,
			"active_kid": active_kid,
			"keys": jwt_keys.get_public_jwks(),
		}
	)


@route(
	"/health",
	methods=("GET",),
	auth="public",
	summary="Service health status",
	description="Health check endpoint for the auth service.",
)
@handle_api_errors
def get_health():
	"""Health check endpoint for the auth service."""
	return success_response(
		data={
			"status": "healthy",
			"service": "oan_auth_service",
			"api_version": "v1",
		}
	)


@route(
	"/metadata",
	methods=("GET",),
	auth="public",
	summary="Aggregated form and reference metadata",
	description="Aggregate public dropdown and reference metadata across installed apps.",
)
@handle_api_errors
def get_metadata():
	"""Aggregate public dropdown and reference metadata across installed apps.

	Broadcasts the `on_metadata` hook across installed apps.
	Subscribers return a tuple: (namespace: str, metadata_dict: dict).

	Hook contract:
	    def hook_handler() -> tuple[str, dict | None]:
	        # Must return (namespace: str, metadata: dict | None)
	        return "my_namespace", {...}
	"""
	data = {
		"auth": {
			"self_registerable_roles": settings.self_registerable_roles(),
		}
	}

	for hook_path in frappe.get_hooks("on_metadata"):
		try:
			res = frappe.get_attr(hook_path)()
			if isinstance(res, (tuple, list)) and len(res) == 2:
				namespace, meta_data = res
				if meta_data and isinstance(meta_data, dict):
					data[namespace] = meta_data
			elif res is not None:
				frappe.log_error(
					title=f"on_metadata hook invalid return: {hook_path}",
					message=f"Expected (namespace, dict | None), got {type(res).__name__}: {res!r}",
				)
		except Exception:
			frappe.log_error(
				title=f"on_metadata hook failed: {hook_path}",
				message=frappe.get_traceback(),
			)

	return success_response(data=data, message=_("Metadata retrieved successfully"))


# ---------------------------------------------------------------------------
# Login options (OAN IAM Service rows)
# ---------------------------------------------------------------------------
# The frontend sends a row's `key`; it never sees an IAM URL or a provider id.
# See docs/IAM_LOGIN_DISCOVERY_PLAN.md.


def _iam_error(exc: Exception):
	"""Error envelope for an IAM that is down (503) or answered unusably (502).

	For an unusable answer (`IAMBadResponseError`), IAM's body goes to the caller
	as sent in `details["upstream"]`. An IAM that is down or unreachable gets a fixed message.

	Returned rather than raised: `handle_api_errors` writes an Error Log row for
	every 5xx it catches, and these endpoints are guest-reachable. iam_tokens
	already logs each failure once per window.
	"""
	details = None
	if isinstance(exc, iam_tokens.IAMUnavailableError):
		status, code, message = 503, "SERVICE_UNAVAILABLE", _("Identity service unavailable")
	else:
		status, code, message = 502, "BAD_GATEWAY", _("Identity service returned an unexpected response")
		upstream_body = getattr(exc, "upstream_body", None)
		if upstream_body:
			details = {"upstream": upstream_body}
	frappe.response["http_status_code"] = status
	frappe.local.message_log = []
	return error_response(message, code, details=details)


def _iam_session_cookies(service) -> dict[str, str]:
	"""The request's IAM session cookies for `service`: its prefixed access, ID token and session cookies only.

	Never another option's cookies, and never the CSRF cookie: IAM gets only
	what it needs to find this option's session.
	"""
	request_cookies = frappe.request.cookies if frappe.request else {}
	cookies = {}
	for base in iam_tokens.SESSION_COOKIES:
		name = iam_tokens.cookie_name(base, service.cookie_prefix)
		if value := request_cookies.get(name):
			cookies[name] = value
	return cookies


def _relay_set_cookies(set_cookies: list[str]) -> None:
	# Relayed unchanged: they carry IAM's cookie names, path and parent domain.
	for header in set_cookies:
		frappe.local.response_headers.add("Set-Cookie", header)


def _enabled_iam_service(key: str | None = None):
	"""The enabled IAM login option `key`, or a 400. The same answer for unknown, disabled and `local`.

	If `key` is None, empty, or 'default', defaults to the single enabled IAM option if only one exists.
	"""
	if not key or key == "default":
		iam_options = [s for s in settings.iam_services() if s.key != settings.LOCAL_LOGIN_KEY]
		if len(iam_options) == 1:
			return iam_options[0]
		if not iam_options:
			frappe.throw(_("No identity provider login option is enabled."), frappe.ValidationError)
		frappe.throw(_("Multiple login options exist; 'key' is required."), frappe.ValidationError)

	service = settings.iam_service(key)
	if service is None:
		frappe.throw(_("Unknown login option."), frappe.ValidationError)
	return service


@route(
	"/iam/providers",
	methods=("GET",),
	auth="public",
	summary="List login options",
	description="Enabled login options in display order: one button per entry. Key `local` means this app's own username and password form, which posts to `/api/v1/auth/login`; any other key starts through `/api/v1/auth/iam/login`. Returns `default_provider` if only one IAM login option is enabled. Each entry carries `application`, the Keycloak client the option reads roles under (empty for `local`), so a caller can find the client of a realm by its option key. No secrets. Reads the database, never an IAM, so an IAM outage does not hide its button.",
)
@handle_api_errors
def get_iam_providers():
	"""Return `key`, `label`, `icon_url` and `application` of every enabled `OAN IAM Service` row, plus `default_provider` if only one is enabled."""
	services = settings.iam_services()
	providers = [
		{"key": s.key, "label": s.label, "icon_url": s.icon or "", "application": s.application or ""}
		for s in services
	]
	iam_services = [s for s in services if s.key != settings.LOCAL_LOGIN_KEY]
	default_provider = iam_services[0].key if len(iam_services) == 1 else None
	return success_response(data={"providers": providers, "default_provider": default_provider})


@route(
	"/iam/login",
	auth="public",
	summary="Start a login option",
	description="Start the login of an enabled IAM login option and return the identity provider URL to send the browser to (`window.location = redirect_url`). `key` is optional if only one IAM login option is enabled. `return_url` must be an absolute http(s) URL; which callers may use this endpoint is controlled at the gateway. Also returns the option's `cookie_prefix`: after the IAM callback, the access token is in the `<cookie_prefix>X-Access-Token` cookie. Unknown, disabled or `local` key, or a `return_url` that is not an absolute URL: 400. IAM answered unusably: 502. IAM unreachable: 503.",
)
@validate_request(IAMLoginSchema)
@handle_api_errors
@rate_limit(limit=30, seconds=60)
def iam_login(return_url: str, key: str | None = None):
	"""Start login option `key` at its IAM, after checking `return_url`.

	IAM redirects the browser to whatever `redirect_uri` it is given, unchecked.
	Which consumers may call this is decided at the gateway, so only the shape
	of `return_url` is checked here.
	"""
	service = _enabled_iam_service(key)

	if iam_tokens.origin_of(return_url) is None:
		frappe.throw(_("return_url is not allowed for this login option."), frappe.ValidationError)

	try:
		redirect_url = iam_tokens.start_login(service, return_url)
	except (iam_tokens.IAMUnavailableError, iam_tokens.IAMBadResponseError) as exc:
		return _iam_error(exc)

	return success_response(
		data={"redirect_url": redirect_url, "iam": service.key, "cookie_prefix": service.cookie_prefix}
	)


def _iam_service_for_session(access_token: str):
	"""The enabled login option whose IAM owns `access_token`'s session, else 400 or 401.

	Routed by the unverified `iss`, the same rule the middleware uses. Safe: a
	forged `iss` only picks which configured IAM receives the caller's own
	cookies, and that IAM checks the session. No IAM is called for a refusal.
	"""
	issuer = iam_tokens.peek_issuer(access_token)
	if issuer is not None and issuer == settings.issuer():
		frappe.throw(
			_("This app's sessions are refreshed and ended with `refresh_token`."), frappe.ValidationError
		)
	try:
		return iam_tokens.service_for_token(access_token)
	except tokens.TokenError as exc:
		raise frappe.AuthenticationError(_("Invalid token")) from exc


def _iam_logout(service):
	"""End the IAM session and, server-to-server, the identity provider session.

	Does what IAM's browser logout redirect would, so the user stays on the page:
	IAM deletes its refresh token and answers with cookie-clearing `Set-Cookie`
	headers, relayed here, and a redirect to the provider's
	`end_session_endpoint`, called here. If that call fails, its URL is returned
	for the browser to follow instead.
	"""
	try:
		set_cookies, logout_url = iam_tokens.logout(service, _iam_session_cookies(service))
	except (iam_tokens.IAMUnavailableError, iam_tokens.IAMBadResponseError) as exc:
		return _iam_error(exc)

	_relay_set_cookies(set_cookies)

	data = {"logged_out": True, "provider_logout": False}
	if logout_url:
		if iam_tokens.end_provider_session(logout_url, service):
			data["provider_logout"] = True
		else:
			data["logout_url"] = logout_url
	return success_response(data=data)


def _iam_refresh(service):
	"""Have the option's IAM refresh the browser's session, and relay its new cookies.

	This app cannot refresh an IAM token; IAM refreshes from its own session
	cookie. Proxying the call keeps IAM's URL out of the UI.
	"""
	cookies = _iam_session_cookies(service)
	session_cookie = iam_tokens.cookie_name(iam_tokens.SESSION_COOKIE, service.cookie_prefix)
	if session_cookie not in cookies:
		# No IAM session to refresh: answer without calling IAM.
		raise frappe.AuthenticationError(_("No session to refresh."))

	try:
		ok, set_cookies = iam_tokens.refresh(service, cookies)
	except (iam_tokens.IAMUnavailableError, iam_tokens.IAMBadResponseError) as exc:
		return _iam_error(exc)

	# Relayed on failure too: IAM may clear its cookies when the session is gone.
	_relay_set_cookies(set_cookies)
	if not ok:
		frappe.response["http_status_code"] = 401
		frappe.local.message_log = []
		return error_response(_("Session expired. Sign in again."), "AUTHENTICATION_ERROR")

	access_cookie = iam_tokens.cookie_name(iam_tokens.ACCESS_COOKIE, service.cookie_prefix)
	refreshed = any(h.split("=", 1)[0].strip() == access_cookie for h in set_cookies)
	return success_response(data={"refreshed": refreshed})
