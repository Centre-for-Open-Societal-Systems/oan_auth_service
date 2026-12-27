"""Admin user, role and permission endpoints, under `/api/v1/admin`. Rules: docs/ADMIN_API_RULES.md."""

import functools
import random
import secrets
import string
import time

import frappe
from frappe import N_, _
from frappe.core.doctype.doctype.doctype import clear_permissions_cache, validate_permissions_for_doctype
from frappe.permissions import (
	ALL_USER_ROLE,
	GUEST_ROLE,
	SYSTEM_USER_ROLE,
	reset_perms,
	setup_custom_perms,
	update_permission_property,
)
from frappe.permissions import rights as RIGHTS
from frappe.query_builder.functions import Count
from frappe.utils.password import set_encrypted_password
from pydantic import BaseModel, Field, field_validator

from oan_auth_service.api import keycloak_roles, permission_rules, tokens
from oan_auth_service.api.iam_users import (
	is_delegated_user,
	resolve_user,
	sync_profile,
	sync_roles,
	user_name_for_sub,
)
from oan_auth_service.api.router import prefixed
from oan_auth_service.api.utils import (
	LoginEmail,
	PageParams,
	SafeEmail,
	assemble_phone_number,
	handle_api_errors,
	page_meta,
	parse_multi_value,
	require_rule,
	split_phone_number,
	success_response,
	validate_mobile,
	validate_request,
	validate_temporary_password,
)
from oan_auth_service.api.v1.auth import (
	LOGIN_EMAIL_FIELD,
	MUST_CHANGE_PASSWORD_FIELD,
	collect_profiles,
	create_account,
	issue_temporary_password,
	revoke_all_for_user,
	set_login_email,
)
from oan_auth_service.config import settings

route = prefixed("/api/v1/admin")

# Implied by user type rather than granted (see `tokens.resolve_roles`), so
# assigning or removing one is meaningless.
_AMBIENT_ROLES = {ALL_USER_ROLE, GUEST_ROLE, SYSTEM_USER_ROLE}

_DELEGATED_ROLES_MESSAGE = "Roles for IAM-delegated users are managed by the identity provider."


# ---------------------------------------------------------------------------
# Request schemas
# ---------------------------------------------------------------------------


def _check_temporary_password(v: str | None) -> str | None:
	return validate_temporary_password(v) if v else v


class UserRefSchema(BaseModel):
	user_id: str = Field(..., min_length=1, title=N_("User ID"), description="User id")


class RoleRefSchema(UserRefSchema):
	role: str = Field(..., min_length=1)


class AdminCreateUserSchema(BaseModel):
	model_config = {"extra": "allow"}

	full_name: str = Field(..., min_length=1, max_length=140)
	email: LoginEmail = None
	phone_number: str | None = Field(
		default=None,
		description="E.164 number, or national digits when country_code is provided.",
	)
	country_code: str | None = None
	roles: list[str] | str | None = None
	temporary_password: str | None = Field(
		default=None, max_length=128, description="Generated and returned when omitted."
	)

	_temporary_password = field_validator("temporary_password")(_check_temporary_password)


class AdminEnsureDelegatedUserSchema(BaseModel):
	model_config = {"extra": "forbid"}

	realm: str = Field(..., min_length=1, description="Keycloak realm of the login option")
	client_id: str = Field(..., min_length=1, description="The service's Keycloak client (Application)")
	sub: str = Field(..., min_length=1, description="The user's id in the identity provider (token `sub`)")
	username: str | None = None
	email: str | None = None
	first_name: str | None = None
	last_name: str | None = None
	roles: list[str] | str | None = Field(
		default=None, description="Client roles the user holds; applied only when the user is created"
	)


class AdminListUsersSchema(PageParams):
	# Deep OFFSETs read and discard every skipped row; narrow with a filter instead.
	page: int = Field(default=1, ge=1, le=1000, description="Page number, 1-indexed")
	search: str | None = Field(
		default=None, description="Starts-with match on full name, user id, login email or mobile"
	)
	email: SafeEmail | None = Field(default=None, description="Exact login email")
	phone_number: str | None = Field(default=None, description="Exact mobile number, E.164")
	role: str | None = None
	enabled: bool | None = None


class AdminUpdateUserSchema(UserRefSchema):
	first_name: str | None = Field(default=None, min_length=1, max_length=140)
	last_name: str | None = Field(default=None, max_length=140)
	email: LoginEmail = Field(default=None, description="Empty string or null clears it")
	phone_number: str | None = Field(default=None, description="Empty string or null clears it")
	country_code: str | None = None
	enabled: bool | None = None


class AdminRolesSchema(UserRefSchema):
	roles: list[str] | str = Field(..., description="Role names, as a list or comma-separated")


class PermissionQuerySchema(BaseModel):
	role: str | None = Field(default=None, description="Limit to one role")
	doctype: str | None = Field(default=None, description="Limit to one doctype")


class PermissionTargetSchema(BaseModel):
	role: str = Field(..., min_length=1)
	doctype: str = Field(..., min_length=1)


class SetPermissionSchema(PermissionTargetSchema):
	model_config = {"extra": "forbid"}

	permlevel: int = Field(default=0, ge=0, le=9)
	permissions: dict[str, bool] = Field(
		..., min_length=1, description='Right name to granted flag, e.g. {"read": true, "write": false}'
	)


class DeletePermissionSchema(PermissionTargetSchema):
	model_config = {"extra": "forbid"}

	permlevel: int = Field(default=0, ge=0, le=9)


class PermissionResetSchema(BaseModel):
	model_config = {"extra": "forbid"}

	doctype: str = Field(..., min_length=1)


class AdminCredentialsSchema(BaseModel):
	model_config = {"extra": "forbid"}

	realm: str = Field(..., min_length=1, description="Keycloak realm of the login option")
	client_id: str = Field(
		..., min_length=1, description="The service's Keycloak client; also its admin client"
	)
	client_secret: str = Field(
		..., min_length=1, description="Secret of that client; stored encrypted, never returned"
	)


class RoleNameSchema(BaseModel):
	role: str = Field(..., min_length=1, max_length=140, title=N_("Role"), description="Role name")


class AdminCreateRoleSchema(RoleNameSchema):
	pass


class AdminUpdateRoleSchema(RoleNameSchema):
	disabled: bool = Field(..., description="Disabling a role removes it from every user who holds it")


class UserPermissionRefSchema(UserRefSchema):
	name: str = Field(..., min_length=1, description="User Permission id")


class AdminAddUserPermissionSchema(UserRefSchema):
	allow: str = Field(..., min_length=1, description="Service doctype the user is restricted on")
	for_value: str = Field(..., min_length=1, description="The one record of `allow` the user may access")
	apply_to_all_doctypes: bool = Field(
		default=True, description="Apply to every doctype linking to `allow`, or only `applicable_for`"
	)
	applicable_for: str | None = Field(default=None, description="Service doctype it applies to")
	is_default: bool = False


class AdminTemporaryPasswordSchema(UserRefSchema):
	temporary_password: str | None = Field(
		default=None, max_length=128, description="Generated and returned when omitted."
	)

	_temporary_password = field_validator("temporary_password")(_check_temporary_password)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _generate_temporary_password(length: int = 16) -> str:
	"""A random password that always satisfies `validate_temporary_password`."""
	alphabet = string.ascii_letters + string.digits
	while True:
		pwd = "".join(secrets.choice(alphabet) for _ in range(length))
		if any(c.isalpha() for c in pwd) and any(c.isdigit() for c in pwd):
			return pwd


def _service_prefix() -> tuple[str, ...]:
	"""The configured service prefixes, or 400 when there are none."""
	prefixes = settings.service_prefixes()
	if not prefixes:
		frappe.throw(
			_("No service prefix is configured: set the oan_service_prefix hook or service_prefix."),
			frappe.ValidationError,
		)
	return prefixes


# Largest `total_count` the user list reports; matches beyond it are still paged.
USER_LIST_COUNT_CAP = 10_000


def _escape_like(value: str) -> str:
	"""Escape `\\`, `%` and `_` so `value` matches literally inside a LIKE pattern."""
	return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _in_scope(name: str) -> bool:
	return settings.name_in_scope(name, _service_prefix())


def _role_in_scope(name: str) -> bool:
	"""A role is managed here when it carries the service prefix, or when it already exists on the service's Keycloak
	client (someone added it there first, or it was created through `POST /roles`). Keycloak is asked only for a
	name without the prefix. A reserved role never counts, whatever Keycloak holds."""
	if _in_scope(name):
		return True
	return name not in _RESERVED_ROLES and name in keycloak_roles.client_role_names()


def _keycloak_role_rows(**kwargs) -> list:
	"""Existing, enabled Frappe roles whose name is a role of the service's Keycloak client, outside the prefix."""
	names = keycloak_roles.client_role_names() - _RESERVED_ROLES
	if not names:
		return []
	return frappe.get_all("Role", filters={"disabled": 0, "name": ["in", sorted(names)]}, **kwargs)


# This app's own doctypes are never service doctypes, whatever the prefix: with
# `service_prefix: "OAN"` they would match, and `OAN IAM Service` decides which
# tokens are accepted and which roles they grant. Its rules stay System Manager only.
_OWN_MODULE = "OAN Auth"


def _doctype_in_scope(doctype: str, module: str | None = None) -> bool:
	"""In scope by name (prefix) or by module (`OAN Admin Settings`); never this app's own module."""
	if module is None:
		module = frappe.db.get_value("DocType", doctype, "module")
	if module == _OWN_MODULE:
		return False
	return _in_scope(doctype) or module in settings.service_modules()


def _name_filters(prefixes: tuple[str, ...]) -> list[list[str]]:
	"""`or_filters` matching names equal to a prefix, or starting with it and a space."""
	return [f for p in prefixes for f in (["name", "=", p], ["name", "like", f"{_escape_like(p)} %"])]


def _like_any(column, prefixes: tuple[str, ...]):
	"""Query Builder condition matching `column` against any prefix, as `_name_filters` does."""
	cond = None
	for p in prefixes:
		part = (column == p) | column.like(f"{_escape_like(p)} %")
		cond = part if cond is None else cond | part
	return cond


def _holds_role(user: str, prefixes: tuple[str, ...] | None = None, role: str | None = None) -> bool:
	"""Whether `user` holds `role`, or a role starting with one of `prefixes`, read from Has Role."""
	has_role = frappe.qb.DocType("Has Role")
	cond = (has_role.parenttype == "User") & (has_role.parent == user)
	cond &= (has_role.role == role) if role else _like_any(has_role.role, prefixes)
	return bool(frappe.qb.from_(has_role).select(has_role.name).where(cond).limit(1).run())


def _resolve_target(user_id: str) -> str:
	"""Return `user_id` if it names a real account holding a service role, or raise 404."""
	user_id = user_id.strip()
	prefix = _service_prefix()
	if user_id == "Guest" or not frappe.db.exists("User", user_id) or not _holds_role(user_id, prefix):
		raise frappe.DoesNotExistError(_("User not found"))
	return user_id


def _guard_protected(user: str, action: str) -> None:
	"""Refuse `action` on the Administrator account or on the caller's own."""
	if user == "Administrator":
		frappe.throw(_("Cannot {0} the Administrator account.").format(action), frappe.PermissionError)
	if user == frappe.session.user:
		frappe.throw(_("Cannot {0} your own account.").format(action), frappe.PermissionError)


def _guard_privileged(user: str) -> None:
	"""Refuse changes to an Administrator account unless the caller is Administrator."""
	caller = frappe.session.user
	if caller == "Administrator" or user == caller:
		return
	if user == "Administrator" or _holds_role(user, role="Administrator"):
		frappe.throw(
			_("Only the Administrator user may modify an administrator account."), frappe.PermissionError
		)


def _guard_role_change(user: str) -> None:
	_guard_protected(user, "change roles of")
	if is_delegated_user(user):
		frappe.throw(_(_DELEGATED_ROLES_MESSAGE), frappe.PermissionError)


def _login_options(realm: str, client_id: str) -> list:
	"""The enabled login options of `realm` whose Application is `client_id`, or 404."""
	suffix = f"/realms/{realm}"
	matches = [
		s
		for s in settings.iam_services()
		if s.application == client_id and (s.issuer or "").rstrip("/").endswith(suffix)
	]
	if not matches:
		frappe.throw(
			_("No login option for realm {0} with application {1}.").format(realm, client_id),
			frappe.DoesNotExistError,
		)
	return matches


def _validate_roles(roles: list[str]) -> list[str]:
	"""Check every role exists and the caller may grant it."""
	for r in roles:
		if not _role_in_scope(r) or r in _AMBIENT_ROLES or not frappe.db.exists("Role", r):
			frappe.throw(_("Role '{0}' cannot be assigned").format(r), frappe.ValidationError)
		if r == "Administrator" and frappe.session.user != "Administrator":
			frappe.throw(
				_("Only the Administrator user may grant the Administrator role."), frappe.PermissionError
			)
	return roles


def _assert_unique(field: str, value: str, user: str, message: str) -> None:
	"""Raise unless no other User or Contact already holds `value`."""
	if field == "email":
		taken = frappe.db.exists(
			"User", {LOGIN_EMAIL_FIELD: value, "name": ("!=", user)}
		) or frappe.db.exists(
			"Contact Email", {"email_id": value, "parent": ("not in", _contacts_of(user) or [""])}
		)
	else:
		taken = frappe.db.exists("User", {"mobile_no": value, "name": ("!=", user)}) or frappe.db.exists(
			"Contact Phone", {"phone": value, "parent": ("not in", _contacts_of(user) or [""])}
		)
	if taken:
		frappe.throw(message, frappe.ValidationError)


def _contacts_of(user: str) -> list[str]:
	return frappe.get_all("Contact", filters={"user": user}, pluck="name")


def _user_summary(row, roles: list[str] | None = None) -> dict:
	"""The public shape of a user, from a User doc or a row carrying the same fields.

	Pass `roles` when summarising many rows, so they are not resolved one by one.
	"""
	phone_cc, phone_nat = split_phone_number(row.mobile_no)
	return {
		"user": row.name,
		"first_name": row.first_name,
		"last_name": row.last_name,
		"full_name": row.full_name,
		"login_email": row.get(LOGIN_EMAIL_FIELD),
		"mobile_no": row.mobile_no,
		"country_code": phone_cc,
		"phone_number": phone_nat,
		"roles": tokens.resolve_roles(row.name) if roles is None else roles,
		"enabled": bool(row.enabled),
		"must_change_password": bool(row.get(MUST_CHANGE_PASSWORD_FIELD)),
		"is_delegated": is_delegated_user(row.name),
		"creation": str(row.creation),
	}


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------


@route(
	"/users",
	methods=("GET",),
	summary="Admin: list users",
	description="List user accounts holding a role of this service, newest first. Filter by free-text `search`, exact `email` or `phone_number`, `role` and `enabled`.",
)
@validate_request(AdminListUsersSchema)
@handle_api_errors
@require_rule("User", "read")
def list_users(
	page: int = 1,
	page_size: int = 20,
	search: str | None = None,
	email: str | None = None,
	phone_number: str | None = None,
	role: str | None = None,
	enabled: bool | None = None,
):
	user = frappe.qb.DocType("User")
	has_role = frappe.qb.DocType("Has Role")

	prefix = _service_prefix()
	query = frappe.qb.from_(user).where(user.name != "Guest")
	query = query.where(
		user.name.isin(
			frappe.qb.from_(has_role)
			.select(has_role.parent)
			.where((has_role.parenttype == "User") & _like_any(has_role.role, prefix))
		)
	)
	if enabled is not None:
		query = query.where(user.enabled == int(enabled))
	if role:
		query = query.where(
			user.name.isin(
				frappe.qb.from_(has_role)
				.select(has_role.parent)
				.where((has_role.parenttype == "User") & (has_role.role == role.strip()))
			)
		)
	if email:
		query = query.where(getattr(user, LOGIN_EMAIL_FIELD) == email.strip().lower())
	if phone_number:
		query = query.where(user.mobile_no == validate_mobile(phone_number))
	if search and search.strip():
		# Prefix match only: a leading wildcard cannot use an index and scans the table.
		pattern = f"{_escape_like(search.strip())}%"
		query = query.where(
			user.full_name.like(pattern)
			| user.name.like(pattern)
			| getattr(user, LOGIN_EMAIL_FIELD).like(pattern)
			| user.mobile_no.like(pattern)
		)

	# Counted over a capped subquery so a broad filter stops at the cap rather
	# than scanning every match.
	capped = query.select(user.name).limit(USER_LIST_COUNT_CAP).as_("capped")
	total = frappe.qb.from_(capped).select(Count("*")).run()[0][0]
	rows = (
		query.select(
			user.name,
			user.first_name,
			user.last_name,
			user.full_name,
			user.mobile_no,
			user.enabled,
			user.creation,
			getattr(user, LOGIN_EMAIL_FIELD),
			getattr(user, MUST_CHANGE_PASSWORD_FIELD),
		)
		.orderby(user.creation, order=frappe.qb.desc)
		.limit(page_size)
		.offset((page - 1) * page_size)
		.run(as_dict=True)
	)

	# Granted roles of every listed user from one query, in `tokens.resolve_roles` form.
	names = [r.name for r in rows]
	has_role = frappe.qb.DocType("Has Role")
	granted = (
		frappe.qb.from_(has_role)
		.select(has_role.parent, has_role.role)
		.where((has_role.parenttype == "User") & has_role.parent.isin(names or [""]))
		.run()
	)
	roles: dict[str, set[str]] = {n: set() for n in names}
	for parent, role in granted:
		if role not in _AMBIENT_ROLES:
			roles[parent].add(role)
	roles = {n: sorted(r) for n, r in roles.items()}
	return success_response(
		data=[_user_summary(r, roles[r.name]) for r in rows], pagination=page_meta(total, page, page_size)
	)


@route(
	"/users",
	methods=("POST",),
	status=201,
	summary="Admin: onboard a user",
	description="Create an account with any roles and a temporary password the user must replace at first sign-in. No tokens are issued. A generated temporary password is returned once, in the response.",
)
@validate_request(AdminCreateUserSchema)
@handle_api_errors
@require_rule("User", "create")
def create_user(
	full_name: str,
	email: str | None = None,
	phone_number: str | None = None,
	country_code: str | None = None,
	roles: list[str] | str | None = None,
	temporary_password: str | None = None,
	**kwargs,
):
	if not (email or phone_number):
		frappe.throw(_("Provide an email or a phone number."), frappe.ValidationError)

	requested_roles = parse_multi_value(roles)
	if not requested_roles and (default_role := frappe.conf.get("jwt_default_registration_role")):
		requested_roles = [default_role]
	if not requested_roles:
		frappe.throw(_("Provide at least one role of this service."), frappe.ValidationError)
	_validate_roles(requested_roles)

	user_doc = create_account(
		full_name=full_name,
		email=email,
		phone_number=phone_number,
		country_code=country_code,
		roles=requested_roles,
		role=requested_roles[0] if requested_roles else None,
		hook_kwargs={k: v for k, v in kwargs.items() if k not in ("cmd", "phone")},
	)

	generated = not temporary_password
	pwd = temporary_password or _generate_temporary_password()
	issue_temporary_password(user_doc.name, pwd)

	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit

	data = _user_summary(frappe.get_doc("User", user_doc.name))
	if generated:
		data["temporary_password"] = pwd
	return success_response(data=data, message=_("User created"))


@route(
	"/delegated-users",
	methods=("POST",),
	summary="Admin: ensure a delegated user exists",
	description="Create the local account that an identity-provider user would get at first sign-in, on every login option of `realm` whose Application is `client_id`. An account that already exists is left unchanged, so the call is safe to repeat. A new account gets the service roles in `roles` and the option's default roles; the next sign-in syncs them again. Answers 404 when no login option matches.",
)
@validate_request(AdminEnsureDelegatedUserSchema)
@handle_api_errors
@require_rule("User", "create")
def ensure_delegated_user(
	realm: str,
	client_id: str,
	sub: str,
	username: str | None = None,
	email: str | None = None,
	first_name: str | None = None,
	last_name: str | None = None,
	roles: list[str] | str | None = None,
):
	services = _login_options(realm, client_id)
	granted = [r for r in parse_multi_value(roles) if _role_in_scope(r)]
	principal = {
		"sub": sub,
		"preferred_username": username,
		"email": email,
		"given_name": first_name,
		"family_name": last_name,
		"client_roles": {client_id: granted},
	}

	results = []
	for service in services:
		user = user_name_for_sub(sub, service.key)
		created = not frappe.db.exists("User", user)
		if created:
			resolve_user(principal, service)
			sync_profile(user, principal)
			sync_roles(user, principal, service)
			frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
		results.append({"login_option": service.key, "user": user, "created": created})

	return success_response(data={"users": results})


@route(
	"/users/<user_id>",
	methods=("GET",),
	summary="Admin: get a user",
	description="Account details, roles and app-specific profiles of any user.",
)
@validate_request(UserRefSchema)
@handle_api_errors
@require_rule("User", "read")
def get_user(user_id: str):
	user_doc = frappe.get_doc("User", _resolve_target(user_id))
	data = _user_summary(user_doc)
	if profiles := collect_profiles(user_doc, data["roles"]):
		data["profiles"] = profiles
	return success_response(data=data)


@route(
	"/users/<user_id>",
	methods=("PATCH",),
	summary="Admin: update a user",
	description="Change name, login email, mobile number or enabled status. Only the fields sent are changed. An email or a phone number must remain. Disabling revokes every refresh token.",
)
@validate_request(AdminUpdateUserSchema, exclude_unset=True)
@handle_api_errors
@require_rule("User", "write")
def update_user(user_id: str, **kwargs):
	user = _resolve_target(user_id)
	_guard_privileged(user)
	user_doc = frappe.get_doc("User", user)

	if "first_name" in kwargs:
		user_doc.first_name = kwargs["first_name"].strip()
	if "last_name" in kwargs:
		user_doc.last_name = (kwargs["last_name"] or "").strip() or None

	phone_changed = False
	if "phone_number" in kwargs:
		phone = None
		if kwargs["phone_number"] and kwargs["phone_number"].strip():
			phone = validate_mobile(
				assemble_phone_number(kwargs["phone_number"], country_code=kwargs.get("country_code"))
			)
			_assert_unique("phone", phone, user, _("A user with this phone number already exists."))
		phone_changed = phone != user_doc.mobile_no
		user_doc.mobile_no = phone

	if "email" in kwargs or "phone_number" in kwargs:
		email_after = (
			(kwargs["email"] or "").strip().lower() or None
			if "email" in kwargs
			else user_doc.get(LOGIN_EMAIL_FIELD)
		)
		if not (email_after or user_doc.mobile_no):
			frappe.throw(_("Keep an email or a phone number."), frappe.ValidationError)

	disabling = False
	if "enabled" in kwargs and kwargs["enabled"] is not None and bool(user_doc.enabled) != kwargs["enabled"]:
		disabling = not kwargs["enabled"]
		if disabling:
			_guard_protected(user, "disable")
		user_doc.enabled = int(kwargs["enabled"])

	user_doc.save(ignore_permissions=True)

	# After the save: set_login_email writes the column directly, and saving the
	# stale doc afterwards would put the old address back.
	if "email" in kwargs:
		email = (kwargs["email"] or "").strip().lower() or None
		if email != user_doc.get(LOGIN_EMAIL_FIELD):
			if email:
				_assert_unique("email", email, user, _("A user with this email address already exists."))
			set_login_email(user, email)

	for contact in _contacts_of(user):
		contact_doc = frappe.get_doc("Contact", contact)  # nosemgrep: oan-get-doc-in-loop
		contact_doc.first_name = user_doc.first_name
		contact_doc.last_name = user_doc.last_name
		if phone_changed:
			contact_doc.set(
				"phone_nos",
				[{"phone": user_doc.mobile_no, "is_primary_mobile_no": 1, "is_primary_phone": 1}]
				if user_doc.mobile_no
				else [],
			)
		contact_doc.save(ignore_permissions=True)

	if disabling:
		revoke_all_for_user(user)

	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(data=_user_summary(frappe.get_doc("User", user)), message=_("User updated"))


@route(
	"/users/<user_id>",
	methods=("DELETE",),
	summary="Admin: delete a user",
	description="Permanently delete an account and its refresh tokens. Refused for the Administrator account, the caller's own account, and an account other records still link to; disable it instead (`PATCH` with `enabled: false`). Records a consuming app created for the user are not touched, so they may be left pointing at a deleted user.",
)
@validate_request(UserRefSchema)
@handle_api_errors
@require_rule("User", "delete")
def delete_user(user_id: str):
	user = _resolve_target(user_id)
	_guard_protected(user, "delete")
	_guard_privileged(user)

	revoke_all_for_user(user)
	try:
		frappe.delete_doc("User", user, ignore_permissions=True)
	except frappe.LinkExistsError:
		frappe.db.rollback()
		frappe.throw(
			_("User '{0}' is linked to other records; disable the account instead.").format(user),
			frappe.ValidationError,
		)
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(data={"user": user}, message=_("User deleted"))


@route(
	"/users/<user_id>/temporary-password",
	methods=("POST",),
	summary="Admin: issue a temporary password",
	description="Set a temporary password the user must replace before signing in, ending every existing session. A generated password is returned once, in the response.",
)
@validate_request(AdminTemporaryPasswordSchema)
@handle_api_errors
@require_rule("User", "write")
def reissue_temporary_password(user_id: str, temporary_password: str | None = None):
	user = _resolve_target(user_id)
	_guard_privileged(user)
	_guard_protected(user, "reset the password of")

	pwd = temporary_password or _generate_temporary_password()
	issue_temporary_password(user, pwd)

	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	data = {"user": user}
	if not temporary_password:
		data["temporary_password"] = pwd
	return success_response(data=data, message=_("Temporary password issued"))


@route(
	"/users/<user_id>/sessions",
	methods=("DELETE",),
	summary="Admin: revoke a user's sessions",
	description="Delete every refresh token the user holds. Access tokens already issued stay valid until they expire.",
)
@validate_request(UserRefSchema)
@handle_api_errors
@require_rule("User", "write")
def revoke_sessions(user_id: str):
	user = _resolve_target(user_id)
	_guard_privileged(user)
	revoked = revoke_all_for_user(user)
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(data={"user": user, "revoked_sessions": revoked})


# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------


@route(
	"/roles",
	methods=("GET",),
	summary="Admin: list assignable roles",
	description="Every enabled role of this service, meaning the ones whose names are a configured service prefix, or start with one and a space.",
)
@handle_api_errors
@require_rule("Role", "read")
def list_roles():
	prefix = _service_prefix()
	roles = frappe.get_all(
		"Role",
		filters={"disabled": 0},
		or_filters=_name_filters(prefix),
		fields=["name", "desk_access"],
		order_by="name asc",
	)
	roles = [r for r in roles if _in_scope(r.name) and r.name not in _AMBIENT_ROLES]
	known = {r.name for r in roles}
	roles += [
		r
		for r in _keycloak_role_rows(fields=["name", "desk_access"])
		if r.name not in known and r.name not in _AMBIENT_ROLES
	]
	roles.sort(key=lambda r: r.name)
	return success_response(data=roles)


@route(
	"/users/<user_id>/roles",
	methods=("GET",),
	summary="Admin: list a user's roles",
	description="Roles granted to the user, without the ones every user holds implicitly.",
)
@validate_request(UserRefSchema)
@handle_api_errors
@require_rule("User", "read")
def get_roles(user_id: str):
	user = _resolve_target(user_id)
	return success_response(data={"user": user, "roles": tokens.resolve_roles(user)})


@route(
	"/users/<user_id>/roles",
	methods=("POST",),
	summary="Admin: grant roles",
	description="Add roles to a user. Roles already held are ignored. The user's refresh tokens are revoked so the next token carries the new roles.",
)
@validate_request(AdminRolesSchema)
@handle_api_errors
@require_rule("User", "write")
def add_roles(user_id: str, roles: list[str] | str):
	user = _resolve_target(user_id)
	_guard_privileged(user)
	_guard_role_change(user)

	requested = _validate_roles(parse_multi_value(roles))
	if not requested:
		frappe.throw(_("Provide at least one role."), frappe.ValidationError)

	held = set(tokens.resolve_roles(user))
	to_add = [r for r in requested if r not in held]
	if to_add:
		user_doc = frappe.get_doc("User", user)
		user_doc.flags.ignore_permissions = True
		user_doc.add_roles(*to_add)
		revoke_all_for_user(user)
		frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit

	return success_response(
		data={"user": user, "roles": tokens.resolve_roles(user)}, message=_("Roles updated")
	)


@route(
	"/users/<user_id>/roles/<role>",
	methods=("DELETE",),
	summary="Admin: revoke a role",
	description="Remove one role from a user. The user's refresh tokens are revoked; access tokens already issued keep the old role claim until they expire.",
)
@validate_request(RoleRefSchema)
@handle_api_errors
@require_rule("User", "write")
def remove_role(user_id: str, role: str):
	user = _resolve_target(user_id)
	_guard_privileged(user)
	_guard_role_change(user)
	if not _role_in_scope(role):
		frappe.throw(_("Role '{0}' is not managed by this service.").format(role), frappe.PermissionError)

	if role in tokens.resolve_roles(user):
		user_doc = frappe.get_doc("User", user)
		user_doc.flags.ignore_permissions = True
		user_doc.remove_roles(role)
		revoke_all_for_user(user)
		frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit

	return success_response(
		data={"user": user, "roles": tokens.resolve_roles(user)}, message=_("Roles updated")
	)


# ---------------------------------------------------------------------------
# Role permissions (service-scoped)
# ---------------------------------------------------------------------------


# Roles that administer the site; a service prefix that happens to match one of these
# (or an ambient role) must still not make its rules editable here.
_RESERVED_ROLES = frozenset((*_AMBIENT_ROLES, "Administrator", "System Manager"))


_CONFLICT_PGCODES = ("40001", "40P01")  # serialization failure, deadlock
_CONFLICT_RETRIES = 3


def _is_write_conflict(exc: Exception) -> bool:
	"""A concurrent transaction made this one fail, so running it again can succeed."""
	return (
		getattr(exc, "pgcode", None) in _CONFLICT_PGCODES
		or isinstance(exc, frappe.QueryDeadlockError)
		or (exc.args and exc.args[0] == 1213)  # MariaDB deadlock
	)


def _retry_on_conflict(fn):
	"""Run `fn` again, in a fresh transaction, when a concurrent write makes it fail.

	Removing permission rules rewrites every rule of the doctype, so two role deletes on one doctype can collide
	under Postgres' snapshot isolation. The failed attempt is rolled back first, so nothing is half done.
	"""

	@functools.wraps(fn)
	def wrapper(*args, **kwargs):
		for attempt in range(_CONFLICT_RETRIES):
			try:
				return fn(*args, **kwargs)
			except Exception as exc:
				if attempt == _CONFLICT_RETRIES - 1 or not _is_write_conflict(exc):
					raise
				frappe.db.rollback()
				time.sleep(random.uniform(0.05, 0.25) * (attempt + 1))

	return wrapper


def _scoped_role(role: str) -> str:
	"""Return `role` if it is a service role that exists, else raise."""
	role = role.strip()
	if role in _RESERVED_ROLES or not _role_in_scope(role) or not frappe.db.exists("Role", role):
		frappe.throw(_("Role '{0}' is not managed by this service.").format(role), frappe.PermissionError)
	return role


def _scoped_doctype(doctype: str) -> str:
	"""Return `doctype` if it is a service doctype that exists, else raise."""
	doctype = doctype.strip()
	if not frappe.db.exists("DocType", doctype) or not _doctype_in_scope(doctype):
		frappe.throw(
			_("DocType '{0}' is not managed by this service.").format(doctype), frappe.PermissionError
		)
	return doctype


def _service_roles() -> set[str]:
	prefix = _service_prefix()
	roles = frappe.get_all(
		"Role",
		filters={"disabled": 0},
		or_filters=_name_filters(prefix),
		pluck="name",
	)
	return {r for r in roles if _in_scope(r)} | {r.name for r in _keycloak_role_rows(fields=["name"])}


def _service_doctypes() -> list[str]:
	prefix = _service_prefix()
	modules = settings.service_modules()
	doctypes = frappe.get_all(
		"DocType",
		filters={"istable": 0},
		or_filters=[*_name_filters(prefix), *([["module", "in", list(modules)]] if modules else [])],
		fields=["name", "module"],
		order_by="name asc",
	)
	return [d.name for d in doctypes if _doctype_in_scope(d.name, d.module)]


@route(
	"/permissions",
	methods=("GET",),
	summary="Admin: list role permissions",
	description="Permission rules of this service's roles on its doctypes (names that are a configured service prefix, or start with one and a space). Filter by `role` and `doctype`. Each rule says whether the doctype runs on its standard rules (the DocType JSON) or on custom rules, whether it is active, and whether it differs from the standard. `if_owner` rules are listed but cannot be edited here.",
)
@validate_request(PermissionQuerySchema)
@handle_api_errors
@require_rule("Custom DocPerm", "read")
def list_permissions(role: str | None = None, doctype: str | None = None):
	doctypes = [_scoped_doctype(doctype)] if doctype else _service_doctypes()
	roles = {_scoped_role(role)} if role else _service_roles()
	rows = [row for d in doctypes for row in permission_rules.rule_rows(d, roles)]
	return success_response(data=rows)


@route(
	"/permissions",
	methods=("PUT",),
	summary="Admin: set role permissions on a doctype",
	description="Grant or revoke individual rights (`read`, `write`, `create`, ...) for a service role on a service doctype. The rule is created when missing. Rights not named are left as they are. The first change to a doctype copies all its standard rules into custom rules; from then on, permission changes in the app's DocType JSON no longer apply on migrate until the doctype is reset.",
)
@validate_request(SetPermissionSchema)
@handle_api_errors
@require_rule("Custom DocPerm", "write")
def set_permissions(role: str, doctype: str, permissions: dict[str, bool], permlevel: int = 0, **kwargs):
	role = _scoped_role(role)
	doctype = _scoped_doctype(doctype)
	if unknown := [p for p in permissions if p not in RIGHTS]:
		frappe.throw(_("Unknown rights: {0}").format(", ".join(unknown)), frappe.ValidationError)

	# Mirrors `frappe.permissions.add_permission`, whose `.save()` cannot skip the doctype
	# permission check (System Manager only); diff against it when upgrading Frappe. `doctype`
	# and `role` were scoped above, and @require_rule has already authorised the caller.
	setup_custom_perms(doctype)
	if not frappe.db.exists(
		"Custom DocPerm", {"parent": doctype, "role": role, "permlevel": permlevel, "if_owner": 0}
	):
		frappe.get_doc(
			{
				"doctype": "Custom DocPerm",
				"__islocal": 1,
				"parent": doctype,
				"parenttype": "DocType",
				"parentfield": "permissions",
				"role": role,
				"permlevel": permlevel,
				"read": 1,
			}
		).insert(ignore_permissions=True)
		validate_permissions_for_doctype(doctype)
	rules = frappe.db.count("Custom DocPerm", {"parent": doctype, "role": role, "permlevel": permlevel})
	if rules > 1:
		frappe.throw(
			_("{0} has several rules for {1} at level {2}; edit them in the desk.").format(
				doctype, role, permlevel
			),
			frappe.ValidationError,
		)
	for ptype, granted in permissions.items():
		update_permission_property(doctype, role, permlevel, ptype, str(int(granted)))
	frappe.db.after_commit.add(lambda: frappe.clear_cache(doctype=doctype))
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(
		data=permission_rules.rule_rows(doctype, {role}), message=_("Permissions updated")
	)


@route(
	"/permissions",
	methods=("DELETE",),
	summary="Admin: remove a role permission rule",
	description="Delete the unconditional permission rule (role, doctype, permlevel) for a service role on a service doctype. The first change to a doctype copies all its standard rules into custom rules; from then on, permission changes in the app's DocType JSON no longer apply on migrate until the doctype is reset.",
)
@validate_request(DeletePermissionSchema)
@handle_api_errors
@require_rule("Custom DocPerm", "delete")
@_retry_on_conflict
def delete_permission(role: str, doctype: str, permlevel: int = 0, **kwargs):
	role = _scoped_role(role)
	doctype = _scoped_doctype(doctype)
	setup_custom_perms(doctype)
	for name in frappe.get_all(
		"Custom DocPerm",
		{"parent": doctype, "role": role, "permlevel": permlevel, "if_owner": 0},
		pluck="name",
	):
		frappe.delete_doc("Custom DocPerm", name, ignore_permissions=True, force=True)
	if not frappe.db.exists("Custom DocPerm", {"parent": doctype}):
		frappe.throw(_("There must be at least one permission rule."), frappe.ValidationError)
	validate_permissions_for_doctype(doctype, for_remove=True, alert=True)
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(data=permission_rules.rule_rows(doctype, {role}), message=_("Permission removed"))


@route(
	"/permissions/reset",
	methods=("POST",),
	summary="Admin: reset a doctype to its standard permissions",
	description="Delete every custom rule of a service doctype, for all roles, so its DocType JSON applies again.",
)
@validate_request(PermissionResetSchema)
@handle_api_errors
@require_rule("Custom DocPerm", "delete")
def reset_permissions(doctype: str, **kwargs):
	doctype = _scoped_doctype(doctype)
	removed = frappe.db.count("Custom DocPerm", {"parent": doctype})
	if removed:
		reset_perms(doctype)
		clear_permissions_cache(doctype)
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(
		data={
			"doctype": doctype,
			"removed_rules": removed,
			"rules": permission_rules.rule_rows(doctype, _service_roles()),
		},
		message=_("Permissions reset"),
	)


# ---------------------------------------------------------------------------
# Role management (service-scoped)
# ---------------------------------------------------------------------------

_ROLE_FIELDS = ["name", "disabled", "desk_access", "is_custom"]


def _role_row(role: str) -> dict:
	row = frappe.db.get_value("Role", role, _ROLE_FIELDS, as_dict=True)
	row["users"] = frappe.db.count("Has Role", {"parenttype": "User", "role": role})
	return row


@route(
	"/roles",
	methods=("POST",),
	status=201,
	summary="Admin: create a role",
	description="Create a role for this service. The name needs no service prefix; a role outside it is managed by the other role endpoints once it exists on the service's Keycloak client, which this call also creates it on. Idempotent: a role that already exists is not recreated but is still created on the Keycloak client if missing. The role has no desk access and no permissions until you grant them.",
)
@validate_request(AdminCreateRoleSchema)
@handle_api_errors
@require_rule("Role", "create")
def create_role(role: str):
	role = role.strip()
	if not role or role in _RESERVED_ROLES:
		frappe.throw(_("Role '{0}' cannot be created").format(role), frappe.ValidationError)
	existed = frappe.db.exists("Role", role)
	if not existed:
		doc = frappe.get_doc({"doctype": "Role", "role_name": role, "desk_access": 0, "is_custom": 1})
		doc.insert(ignore_permissions=True)
	# A role already in Frappe is still mirrored, so a retry repairs one missing from Keycloak.
	# Before the commit: if Keycloak refuses, the request rolls a new Frappe role back too.
	keycloak = keycloak_roles.sync_role(role)
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(
		data={**_role_row(role), "keycloak": keycloak},
		message=_("Role already existed; mirrored to Keycloak") if existed else _("Role created"),
	)


@route(
	"/roles/<role>",
	methods=("GET",),
	summary="Admin: get a role",
	description="One role of this service, with the number of users who hold it. List those users with `GET /users?role=`.",
)
@validate_request(RoleNameSchema)
@handle_api_errors
@require_rule("Role", "read")
def get_role(role: str):
	return success_response(data=_role_row(_scoped_role(role)))


@route(
	"/roles/<role>",
	methods=("PATCH",),
	summary="Admin: enable or disable a role",
	description="Disabling a role removes it from every user who holds it, and enabling it again does not restore them. Refresh tokens of the affected users are not revoked; access tokens already issued keep the old role claim until they expire.",
)
@validate_request(AdminUpdateRoleSchema)
@handle_api_errors
@require_rule("Role", "write")
def update_role(role: str, disabled: bool):
	role = _scoped_role(role)
	if role in _AMBIENT_ROLES or role == "Administrator":
		frappe.throw(_("Role '{0}' cannot be changed").format(role), frappe.PermissionError)
	doc = frappe.get_doc("Role", role)
	if bool(doc.disabled) != disabled:
		doc.disabled = int(disabled)
		doc.flags.ignore_permissions = True
		doc.save()
		frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(data=_role_row(role), message=_("Role updated"))


@route(
	"/roles/<role>",
	methods=("DELETE",),
	summary="Admin: delete a role",
	description="Delete a role created through this API, with its permission rules and its role on the Keycloak client. Roles that ship with an app, and roles still held by a user, are refused.",
)
@validate_request(RoleNameSchema)
@handle_api_errors
@require_rule("Role", "delete")
@_retry_on_conflict
def delete_role(role: str):
	role = _scoped_role(role)
	if not frappe.db.get_value("Role", role, "is_custom"):
		frappe.throw(_("Only roles created through this API can be deleted."), frappe.PermissionError)
	if held := frappe.db.count("Has Role", {"parenttype": "User", "role": role}):
		frappe.throw(
			_("Role '{0}' is held by {1} user(s); revoke it first.").format(role, held),
			frappe.ValidationError,
		)
	# Frappe refuses to delete a role that Custom DocPerm rows still link to. They go in this transaction, so the
	# caller needs no request per rule and a failure leaves the role and its rules as they were.
	doctypes = set()
	for row in frappe.get_all("Custom DocPerm", {"role": role}, ["name", "parent"]):
		frappe.delete_doc("Custom DocPerm", row.name, ignore_permissions=True, force=True)
		doctypes.add(row.parent)
	frappe.delete_doc("Role", role, ignore_permissions=True)
	for doctype in doctypes:
		frappe.db.after_commit.add(lambda doctype=doctype: frappe.clear_cache(doctype=doctype))
	keycloak = keycloak_roles.sync_role(role, delete=True)
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(data={"role": role, "keycloak": keycloak}, message=_("Role deleted"))


# ---------------------------------------------------------------------------
# User permissions (restrict a user to specific records of a service doctype)
# ---------------------------------------------------------------------------

_USER_PERMISSION_FIELDS = [
	"name",
	"user",
	"allow",
	"for_value",
	"apply_to_all_doctypes",
	"applicable_for",
	"is_default",
	"creation",
]


@route(
	"/users/<user_id>/user-permissions",
	methods=("GET",),
	summary="Admin: list a user's record restrictions",
	description="User permissions of the user on this service's doctypes. Restrictions on other doctypes are not shown.",
)
@validate_request(UserRefSchema)
@handle_api_errors
@require_rule("User Permission", "read")
def list_user_permissions(user_id: str):
	user = _resolve_target(user_id)
	rows = frappe.get_all(
		"User Permission", filters={"user": user}, fields=_USER_PERMISSION_FIELDS, order_by="creation asc"
	)
	return success_response(data=[r for r in rows if _doctype_in_scope(r.allow)])


@route(
	"/users/<user_id>/user-permissions",
	methods=("POST",),
	status=201,
	summary="Admin: restrict a user to a record",
	description="Limit the user to one record (`for_value`) of a service doctype (`allow`). With `apply_to_all_doctypes` false, it applies only to the service doctype `applicable_for`.",
)
@validate_request(AdminAddUserPermissionSchema)
@handle_api_errors
@require_rule("User Permission", "create")
def add_user_permission(
	user_id: str,
	allow: str,
	for_value: str,
	apply_to_all_doctypes: bool = True,
	applicable_for: str | None = None,
	is_default: bool = False,
):
	user = _resolve_target(user_id)
	_guard_privileged(user)
	_guard_protected(user, "change record restrictions of")
	allow = _scoped_doctype(allow)
	if apply_to_all_doctypes:
		applicable_for = None
	elif applicable_for:
		applicable_for = _scoped_doctype(applicable_for)
	else:
		frappe.throw(_("Provide `applicable_for` when not applying to all doctypes."), frappe.ValidationError)
	if not frappe.db.exists(allow, for_value):
		frappe.throw(_("{0} '{1}' not found").format(allow, for_value), frappe.DoesNotExistError)

	doc = frappe.get_doc(
		{
			"doctype": "User Permission",
			"user": user,
			"allow": allow,
			"for_value": for_value,
			"apply_to_all_doctypes": int(apply_to_all_doctypes),
			"applicable_for": applicable_for,
			"is_default": int(is_default),
		}
	)
	doc.insert(ignore_permissions=True)
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(
		data=frappe.db.get_value("User Permission", doc.name, _USER_PERMISSION_FIELDS, as_dict=True),
		message=_("Record restriction added"),
	)


@route(
	"/users/<user_id>/user-permissions/<name>",
	methods=("DELETE",),
	summary="Admin: remove a record restriction",
	description="Delete one user permission of the user on a service doctype.",
)
@validate_request(UserPermissionRefSchema)
@handle_api_errors
@require_rule("User Permission", "delete")
def delete_user_permission(user_id: str, name: str):
	user = _resolve_target(user_id)
	_guard_privileged(user)
	_guard_protected(user, "change record restrictions of")
	row = frappe.db.get_value(
		"User Permission", {"name": name, "user": user}, ["name", "allow"], as_dict=True
	)
	if not row or not _doctype_in_scope(row.allow):
		raise frappe.DoesNotExistError(_("User permission not found"))
	frappe.delete_doc("User Permission", row.name, ignore_permissions=True)
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(data={"name": row.name}, message=_("Record restriction removed"))


# ---------------------------------------------------------------------------
# Permission catalogue
# ---------------------------------------------------------------------------


@route(
	"/permissions/catalogue",
	methods=("GET",),
	summary="Admin: roles, doctypes and rights that can be combined",
	description="What `PUT /permissions` accepts: this service's roles, its doctypes and the rights a rule can grant. The rules themselves, standard and custom, come from `GET /permissions`.",
)
@handle_api_errors
@require_rule("Custom DocPerm", "read")
def permission_catalogue():
	return success_response(
		data={
			"roles": sorted(_service_roles() - _AMBIENT_ROLES),
			"doctypes": _service_doctypes(),
			"rights": list(RIGHTS),
		}
	)


# ---------------------------------------------------------------------------
# Keycloak admin credentials (set by the central RBAC when it onboards the service)
# ---------------------------------------------------------------------------


@route(
	"/credentials",
	methods=("PUT",),
	summary="Admin: set the Keycloak admin client of the login option",
	description="Sets `admin_client_id` and `admin_client_secret` on the login options (`OAN IAM Service`) whose realm and Application match, so role changes are mirrored into that Keycloak client. Only those two fields are written. The secret is stored encrypted and never returned. Answers 404 when no login option matches.",
)
@validate_request(AdminCredentialsSchema)
@handle_api_errors
@require_rule("OAN IAM Service", "write")
def set_credentials(realm: str, client_id: str, client_secret: str):
	suffix = f"/realms/{realm}"
	keys = [
		s.key
		for s in frappe.get_all("OAN IAM Service", fields=["key", "issuer", "application"])
		if s.application == client_id and (s.issuer or "").rstrip("/").endswith(suffix)
	]
	if not keys:
		frappe.throw(
			_("No login option for realm {0} with application {1}.").format(realm, client_id),
			frappe.DoesNotExistError,
		)
	for key in keys:
		frappe.db.set_value("OAN IAM Service", key, "admin_client_id", client_id)
		set_encrypted_password("OAN IAM Service", key, client_secret, "admin_client_secret")
	settings.clear_iam_services_cache()
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	return success_response(data={"login_options": keys}, message=_("Credentials updated"))
