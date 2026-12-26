#!/usr/bin/env python3
"""generate_openapi_spec.py.

Dynamically discovers all declared REST routes across oan_auth_service,
introspects request/response models, query/path parameters, security requirements,
and builds openapi_v1.yaml and openapi_v1.public.yaml.

Outputs:
  - openapi_v1.yaml: Engineering/Internal specification with vendor extensions
    (x-schema-confidence).
  - openapi_v1.public.yaml: Public/Gateway contract with vendor extensions stripped.

Usage:
  python3 openapi/generate_openapi_spec.py
"""

import importlib
import inspect
import re
import sys
from pathlib import Path
from typing import Any

import yaml

from oan_auth_service.gateway_apisix import publicize_spec

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
INTERNAL_SPEC_OUTPUT = SCRIPT_DIR / "openapi_v1.yaml"
PUBLIC_SPEC_OUTPUT = SCRIPT_DIR / "openapi_v1.public.yaml"

# The public spec is the client contract: `/v1/...` on the gateway host, no Frappe `/api`
# prefix (docs/API_CONVENTIONS.md). The internal spec keeps the Frappe paths and the
# bench server, for Postman and local calls straight to Frappe.
PUBLIC_SERVERS = [
	{"url": "http://localhost:9080", "description": "Local APISIX gateway"},
	{"url": "https://auth.openagrinet.org", "description": "Production Auth Gateway"},
]


# ---------------------------------------------------------------------------
# Schema building helper functions
# ---------------------------------------------------------------------------
def S(**kw: Any) -> dict[str, Any]:
	return {"type": "string", **kw}


def I(**kw: Any) -> dict[str, Any]:  # noqa: E743
	return {"type": "integer", **kw}


def N(**kw: Any) -> dict[str, Any]:
	return {"type": "number", **kw}


def B(**kw: Any) -> dict[str, Any]:
	return {"type": "boolean", **kw}


def ARR(items: Any, **kw: Any) -> dict[str, Any]:
	return {"type": "array", "items": items, **kw}


def OBJ(
	props: dict[str, Any],
	required: list[str] | None = None,
	description: str | None = None,
	confidence: str | None = None,
	**kw: Any,
) -> dict[str, Any]:
	d: dict[str, Any] = {"type": "object", "properties": props, **kw}
	if required:
		d["required"] = required
	if description:
		d["description"] = description
	if confidence:
		d["x-schema-confidence"] = confidence
	return d


def REF(name: str) -> dict[str, str]:
	return {"$ref": f"#/components/schemas/{name}"}


# ---------------------------------------------------------------------------
# Components: Data Schemas
# ---------------------------------------------------------------------------
DATA_SCHEMAS: dict[str, Any] = {}


def data(name: str, schema: dict[str, Any]) -> str:
	DATA_SCHEMAS[name] = schema
	return name


# Standard Response Envelopes
data(
	"ApiMeta",
	OBJ(
		{
			"api_version": S(example="v1", description="Semantic API version"),
			"status": S(example="current", description="Lifecycle status"),
		},
		required=["api_version"],
	),
)

data(
	"StandardErrorResponse",
	OBJ(
		{
			"status": S(example="error", enum=["error"]),
			"message": S(description="Human-readable error description"),
			"exception": S(nullable=True, description="Exception class name"),
			"errors": ARR(
				OBJ(
					{
						"field": S(nullable=True, description="Field causing the validation error"),
						"message": S(description="Error message for the specific field"),
					}
				),
				nullable=True,
				description="Structured validation errors if applicable",
			),
			"meta": REF("ApiMeta"),
			"request_id": S(format="uuid", nullable=True, description="Tracing correlation ID"),
		},
		required=["status", "message"],
		description="Standard error envelope returned on 4xx/5xx responses",
	),
)

data(
	"TokenPairData",
	OBJ(
		{
			"access_token": S(description="Short-lived JWT access token"),
			"refresh_token": S(description="Single-use cryptographically secure refresh token"),
			"token_type": S(example="Bearer"),
			"expires_in": I(example=900, description="Access token expiration in seconds"),
			"user": S(example="USR-0001", description="Canonical user ID or synthetic email"),
			"roles": ARR(S(), description="Roles assigned to this user"),
			"scope": ARR(S(), nullable=True, description="Narrowed token scope if requested"),
		},
		required=["access_token", "refresh_token", "token_type", "expires_in", "user", "roles"],
		description="Access token and refresh token pair",
	),
)

data(
	"RegisterData",
	OBJ(
		{
			"user": S(example="USR-0001", description="Canonical user ID or synthetic email"),
			"roles": ARR(S(), description="Roles assigned to this user"),
		},
		required=["user", "roles"],
		description="The created account. No tokens are issued; sign in to obtain them.",
	),
)

data(
	"LogoutData",
	OBJ(
		{"revoked": B(description="Whether the refresh token was revoked")},
		required=["revoked"],
	),
)

data(
	"UserMeData",
	OBJ(
		{
			"user": S(description="Unique User ID / internal handle"),
			"first_name": S(nullable=True),
			"last_name": S(nullable=True),
			"full_name": S(description="Full display name"),
			"login_email": S(format="email", nullable=True, description="Authoritative login email"),
			"mobile_no": S(nullable=True, description="Primary contact mobile number in E.164 format"),
			"country_code": S(example="+251", nullable=True, description="E.164 country dialing code"),
			"phone_number": S(
				example="911223344", nullable=True, description="National subscriber phone number"
			),
			"roles": ARR(S(), description="List of assigned roles"),
			"user_type": S(
				nullable=True,
				description="User type of the login option named by `portal`, for picking a view",
			),
			"permissions": ARR(
				S(example="A2C Lead:read"),
				description="`<DocType>:<right>` grants held through DocPerm on installed apps",
			),
			"profiles": OBJ(
				{},
				additionalProperties=True,
				description="App-specific profiles collected from on_user_profile hooks (e.g. grievance)",
			),
		},
		required=["user", "full_name", "roles"],
		description="Introspected user identity and profile claims",
	),
)

data(
	"PublicKeyItem",
	OBJ(
		{
			"kid": S(description="Key Identifier"),
			"kty": S(example="RSA", description="Key Type"),
			"alg": S(example="RS256", description="Algorithm"),
			"use": S(example="sig", description="Key usage"),
			"n": S(description="RSA modulus, base64url"),
			"e": S(example="AQAB", description="RSA public exponent, base64url"),
		},
		required=["kid", "kty", "alg", "use", "n", "e"],
	),
)

data(
	"PublicKeysData",
	OBJ(
		{
			"issuer": S(description="JWT issuer identifier"),
			"algorithm": S(example="RS256"),
			"active_kid": S(description="Currently active Key ID used for signing"),
			"keys": ARR(REF("PublicKeyItem")),
		},
		required=["issuer", "algorithm", "active_kid", "keys"],
		description="RS256 public keys (JWKS) that verify access tokens, and the active signing kid",
	),
)

data(
	"HealthData",
	OBJ(
		{
			"status": S(example="healthy"),
			"service": S(example="oan_auth_service"),
			"api_version": S(example="v1"),
		},
		required=["status", "service", "api_version"],
		description="Service health status",
	),
)

data(
	"MetadataData",
	OBJ(
		{
			"auth": OBJ(
				{
					"self_registerable_roles": ARR(
						S(), description="Roles allowed during public self-registration"
					),
				},
				required=["self_registerable_roles"],
			),
		},
		additionalProperties=True,
		required=["auth"],
		description="Aggregated reference metadata across installed apps",
	),
)

data(
	"MessageOnlyData",
	OBJ(
		{"message": S(description="Status confirmation message")},
		required=["message"],
	),
)

_ADMIN_USER_PROPS = {
	"user": S(example="3f9c0a1b2d4e5f60@id.openagrinet.internal", description="User id"),
	"first_name": S(nullable=True),
	"last_name": S(nullable=True),
	"full_name": S(nullable=True),
	"login_email": S(format="email", nullable=True),
	"mobile_no": S(nullable=True, description="E.164"),
	"country_code": S(example="+251", nullable=True),
	"phone_number": S(example="911223344", nullable=True, description="National subscriber number"),
	"roles": ARR(S(), description="Granted roles, without the implicit ones"),
	"enabled": B(),
	"must_change_password": B(description="Holds a temporary password that must be replaced"),
	"is_delegated": B(description="Signs in through the IAM service; roles are managed there"),
	"creation": S(description="Creation timestamp"),
}
_ADMIN_USER_REQUIRED = ["user", "roles", "enabled", "must_change_password", "is_delegated"]

data(
	"AdminUserData",
	OBJ(_ADMIN_USER_PROPS, required=_ADMIN_USER_REQUIRED, description="A user account as admins see it"),
)

data(
	"AdminUserDetailData",
	OBJ(
		{
			**_ADMIN_USER_PROPS,
			"profiles": OBJ(
				{}, additionalProperties=True, description="App-specific profiles from on_user_profile hooks"
			),
		},
		required=_ADMIN_USER_REQUIRED,
		description="A user account with app-specific profiles",
	),
)

data(
	"AdminCreatedUserData",
	OBJ(
		{
			**_ADMIN_USER_PROPS,
			"temporary_password": S(
				format="password",
				description="Present only when generated by the server. Shown once; hand it to the user.",
			),
		},
		required=_ADMIN_USER_REQUIRED,
		description="The created account",
	),
)

data(
	"AdminUserRolesData",
	OBJ({"user": S(), "roles": ARR(S())}, required=["user", "roles"]),
)

data(
	"AdminRoleItem",
	OBJ({"name": S(example="System Manager"), "desk_access": I(enum=[0, 1])}, required=["name"]),
)

data(
	"AdminSessionsRevokedData",
	OBJ(
		{"user": S(), "revoked_sessions": I(description="Refresh tokens deleted")},
		required=["user", "revoked_sessions"],
	),
)

data(
	"AdminTemporaryPasswordData",
	OBJ(
		{
			"user": S(),
			"temporary_password": S(
				format="password", description="Present only when generated by the server. Shown once."
			),
		},
		required=["user"],
	),
)

data(
	"PaginationMeta",
	OBJ(
		{
			"page": I(),
			"page_size": I(),
			"total_count": I(),
			"total_pages": I(),
			"has_next": B(),
			"has_prev": B(),
		},
		required=["page", "page_size", "total_count", "total_pages", "has_next", "has_prev"],
	),
)


# ---------------------------------------------------------------------------
# Request Body Schemas
# ---------------------------------------------------------------------------
REQ: dict[str, Any] = {}

REQ["RegisterRequest"] = OBJ(
	{
		"password": S(
			format="password",
			minLength=8,
			maxLength=128,
			description="Password meeting complexity requirements (at least 8 characters with letters, numbers, and special characters)",
		),
		"full_name": S(minLength=1, maxLength=140, description="Full name of user or organization"),
		"email": S(format="email", maxLength=140, nullable=True, description="Login email address"),
		"phone_number": S(
			nullable=True,
			description="Phone number. Can be full international E.164 format (e.g. +251911223344) or national subscriber digits when country_code is provided.",
		),
		"country_code": S(
			example="+251",
			nullable=True,
			description="Optional country dialing code (e.g. +251, +91). When provided, phone_number is treated as national digits.",
		),
		"role": S(nullable=True, description="Singular role to request"),
		"roles": ARR(S(), nullable=True, description="Multiple roles to request"),
	},
	required=["password", "full_name"],
	additionalProperties=True,
	description="Payload for registering a new user account with email or phone_number. When country_code is provided, phone_number is treated as the national subscriber number; otherwise, it must be in full international E.164 format.",
)

REQ["LoginRequest"] = OBJ(
	{
		"usr": S(minLength=1, description="Login identifier: email, mobile number, or User ID"),
		"pwd": S(format="password", minLength=1, description="Account password"),
		"remember_me": B(default=False, description="Extend refresh token lifetime to 90 days"),
		"scope": S(nullable=True, description="Optional scope narrowing: comma-separated list of roles"),
	},
	required=["usr", "pwd"],
	description="Credentials to authenticate and obtain token pair",
)

REQ["RefreshTokenRequest"] = OBJ(
	{
		"refresh_token": S(minLength=1, description="Active single-use refresh token"),
	},
	required=["refresh_token"],
	description="Refresh token exchange payload",
)

REQ["LogoutRequest"] = OBJ(
	{
		"refresh_token": S(minLength=1, description="Active refresh token to revoke"),
	},
	required=["refresh_token"],
	description="Revoke refresh token session",
)

REQ["ForgotPasswordRequest"] = OBJ(
	{
		"usr": S(minLength=1, description="Login handle (email or phone number) to initiate recovery"),
	},
	required=["usr"],
	description="Password recovery initiation request",
)

REQ["ResetPasswordRequest"] = OBJ(
	{
		"new_password": S(
			format="password",
			minLength=8,
			maxLength=128,
			description="New account password (min 8 chars, letters, numbers, symbols)",
		),
		"key": S(nullable=True, description="Reset token key received via email link"),
		"usr": S(nullable=True, description="Login identifier (used alongside SMS OTP)"),
		"otp": S(nullable=True, description="Numeric one-time verification code received via SMS"),
	},
	required=["new_password"],
	description="Password reset completion payload. Provide either `key` OR (`usr` and `otp`).",
)

REQ["SetInitialPasswordRequest"] = OBJ(
	{
		"usr": S(minLength=1, description="Login identifier: email, mobile number, or User ID"),
		"current_password": S(format="password", minLength=1, description="The temporary password"),
		"new_password": S(
			format="password",
			minLength=8,
			maxLength=128,
			description="The account holder's own password (min 8 chars, letters, numbers, symbols). Must differ from the temporary one.",
		),
	},
	required=["usr", "current_password", "new_password"],
	description="Replace a temporary password. No token is needed or issued; sign in afterwards.",
)

_TEMPORARY_PASSWORD = S(
	format="password",
	minLength=8,
	maxLength=128,
	nullable=True,
	description="At least 8 characters with a letter and a digit. Generated and returned once when omitted.",
)

REQ["AdminCreateUserRequest"] = OBJ(
	{
		"full_name": S(minLength=1, maxLength=140),
		"email": S(format="email", maxLength=140, nullable=True, description="Login email"),
		"phone_number": S(
			nullable=True, description="E.164, or national digits when country_code is provided"
		),
		"country_code": S(example="+251", nullable=True),
		"roles": ARR(S(), nullable=True, description="Defaults to jwt_default_registration_role"),
		"temporary_password": _TEMPORARY_PASSWORD,
	},
	required=["full_name"],
	additionalProperties=True,
	description="Provide email, phone_number or both. Extra fields are passed to on_user_registered hooks.",
)

REQ["AdminUpdateUserRequest"] = OBJ(
	{
		"first_name": S(minLength=1, maxLength=140),
		"last_name": S(maxLength=140, nullable=True),
		"email": S(format="email", maxLength=140, nullable=True, description="Empty or null clears it"),
		"phone_number": S(nullable=True, description="Empty or null clears it"),
		"country_code": S(example="+251", nullable=True),
		"enabled": B(description="false disables the account and revokes its refresh tokens"),
	},
	description="Only the fields sent are changed.",
)

REQ["AdminRolesRequest"] = OBJ(
	{"roles": ARR(S(), minItems=1, example=["Customer"])},
	required=["roles"],
)

REQ["AdminTemporaryPasswordRequest"] = OBJ({"temporary_password": _TEMPORARY_PASSWORD})

# Query parameters, keyed by request schema class, for GET endpoints.
QUERY_PARAMS: dict[str, list[dict[str, Any]]] = {
	"AdminListUsersSchema": [
		{"name": "page", "in": "query", "schema": I(minimum=1, default=1)},
		{"name": "page_size", "in": "query", "schema": I(minimum=1, maximum=100, default=20)},
		{
			"name": "search",
			"in": "query",
			"schema": S(),
			"description": "Substring of name, user id, login email or mobile",
		},
		{"name": "email", "in": "query", "schema": S(format="email"), "description": "Exact login email"},
		{"name": "phone_number", "in": "query", "schema": S(), "description": "Exact mobile number, E.164"},
		{"name": "role", "in": "query", "schema": S(), "description": "Holds this role"},
		{"name": "enabled", "in": "query", "schema": B()},
	],
	"MeSchema": [
		{
			"name": "portal",
			"in": "query",
			"schema": S(),
			"description": "Key of the login option the user picked",
		},
	],
}

# Request schemas whose fields all arrive in the path or query: no request body.
NO_BODY_SCHEMAS = {"UserRefSchema", "RoleRefSchema", "AdminListUsersSchema", "MeSchema"}


# ---------------------------------------------------------------------------
# Envelope Builder Helper
# ---------------------------------------------------------------------------
def make_envelope(
	data_ref: str, is_list: bool = False, description: str = "Successful response"
) -> dict[str, Any]:
	data_prop = ARR(REF(data_ref)) if is_list else REF(data_ref)
	return OBJ(
		{
			"status": S(example="success", enum=["success"]),
			"message": S(nullable=True, description="Optional response message"),
			"data": data_prop,
			"meta": REF("ApiMeta"),
			"request_id": S(format="uuid", nullable=True, description="Tracing correlation ID"),
		},
		required=["status", "data"],
		description=description,
	)


# Envelope Schemas
ENVELOPES: dict[str, Any] = {
	"TokenPairResponse": make_envelope("TokenPairData", description="Token pair response"),
	"RegisterResponse": make_envelope("RegisterData", description="Registration response"),
	"LogoutResponse": make_envelope("LogoutData", description="Logout revocation response"),
	"UserMeResponse": make_envelope("UserMeData", description="Authenticated user introspection response"),
	"PublicKeysResponse": make_envelope("PublicKeysData", description="Public keys metadata response"),
	"HealthResponse": make_envelope("HealthData", description="Health check response"),
	"MetadataResponse": make_envelope("MetadataData", description="Reference metadata response"),
	"AdminUserResponse": make_envelope("AdminUserData", description="A user account"),
	"AdminUserDetailResponse": make_envelope("AdminUserDetailData", description="A user account"),
	"AdminCreatedUserResponse": make_envelope("AdminCreatedUserData", description="The created account"),
	"AdminUserListResponse": make_envelope(
		"AdminUserData", is_list=True, description="A page of user accounts"
	),
	"AdminUserRolesResponse": make_envelope("AdminUserRolesData", description="A user's roles"),
	"AdminRoleListResponse": make_envelope("AdminRoleItem", is_list=True, description="Assignable roles"),
	"AdminSessionsRevokedResponse": make_envelope("AdminSessionsRevokedData", description="Sessions revoked"),
	"AdminTemporaryPasswordResponse": make_envelope(
		"AdminTemporaryPasswordData", description="Temporary password issued"
	),
	"MessageOnlyResponse": OBJ(
		{
			"status": S(example="success", enum=["success"]),
			"message": S(description="Action confirmation message"),
			"meta": REF("ApiMeta"),
			"request_id": S(format="uuid", nullable=True),
		},
		required=["status", "message"],
		description="Message-only confirmation response",
	),
}
ENVELOPES["AdminUserListResponse"]["properties"]["pagination"] = REF("PaginationMeta")
ENVELOPES["AdminUserListResponse"]["required"].append("pagination")


# ---------------------------------------------------------------------------
# Dynamic Discovery Helpers
# ---------------------------------------------------------------------------
def _import_all_api_modules() -> None:
	"""Dynamically imports all modules under oan_auth_service.api to populate route registry."""
	api_dir = REPO_ROOT / "oan_auth_service" / "api"
	sys.path.insert(0, str(REPO_ROOT))

	# Import router module
	importlib.import_module("oan_auth_service.api.router")

	# Import v1 endpoint modules
	v1_dir = api_dir / "v1"
	if v1_dir.exists():
		for py_file in sorted(v1_dir.glob("*.py")):
			if py_file.name.startswith("_"):
				continue
			mod_name = f"oan_auth_service.api.v1.{py_file.stem}"
			try:
				# nosemgrep: non-literal-import, python.lang.security.audit.non-literal-import.non-literal-import
				importlib.import_module(mod_name)
			except Exception as e:
				print(f"Warning: could not import {mod_name}: {e}", file=sys.stderr)


def _determine_tag(path: str, func_name: str, api_doc_tags: list[str] | None = None) -> str:
	if api_doc_tags and api_doc_tags[0]:
		return api_doc_tags[0]
	path_parts = set(path.strip("/").split("/"))
	if func_name in ("login", "register_user", "refresh", "logout") or any(
		x in path_parts for x in ("login", "register", "refresh", "logout")
	):
		return "Authentication & Session"
	if func_name in ("forgot_password", "reset_password", "set_initial_password") or any(
		x in path_parts
		for x in (
			"forgot-password",
			"reset-password",
			"password",
		)
	):
		return "Password Recovery"
	if func_name in ("get_me", "me") or "me" in path_parts or "profile" in path_parts:
		return "Identity & Profile"
	if func_name in ("get_keys", "get_public_keys", "get_health", "get_metadata") or any(
		x in path_parts for x in ("keys", "health", "metadata")
	):
		return "System & Keys"

	clean = path.removeprefix("/api/v1/").removeprefix("/api/")
	parts = clean.split("/")
	if parts:
		return parts[0].replace("-", " ").replace("_", " ").title()
	return "Authentication & Session"


def _determine_response_schema(
	func_name: str, path: str, method: str, api_doc_resp: Any = None
) -> str | None:
	if api_doc_resp:
		if isinstance(api_doc_resp, str):
			return api_doc_resp
		if hasattr(api_doc_resp, "__name__"):
			return api_doc_resp.__name__

	mapping = {
		"login": "TokenPairResponse",
		"register_user": "RegisterResponse",
		"refresh": "TokenPairResponse",
		"logout": "LogoutResponse",
		"get_me": "UserMeResponse",
		"get_public_keys": "PublicKeysResponse",
		"get_health": "HealthResponse",
		"get_metadata": "MetadataResponse",
		"forgot_password": "MessageOnlyResponse",
		"reset_password": "MessageOnlyResponse",
		"set_initial_password": "MessageOnlyResponse",
		"list_users": "AdminUserListResponse",
		"create_user": "AdminCreatedUserResponse",
		"get_user": "AdminUserDetailResponse",
		"update_user": "AdminUserResponse",
		"revoke_sessions": "AdminSessionsRevokedResponse",
		"reissue_temporary_password": "AdminTemporaryPasswordResponse",
		"get_roles": "AdminUserRolesResponse",
		"add_roles": "AdminUserRolesResponse",
		"remove_role": "AdminUserRolesResponse",
		"list_roles": "AdminRoleListResponse",
	}
	if func_name in mapping:
		return mapping[func_name]

	resp_candidate = f"{func_name.title().replace('_', '')}Response"
	if resp_candidate in ENVELOPES:
		return resp_candidate
	return None


def _determine_request_schema(endpoint_fn: Any, unwrapped: Any, func_name: str) -> str | None:
	schema_cls = getattr(endpoint_fn, "_request_schema", None) or getattr(unwrapped, "_request_schema", None)
	if schema_cls:
		schema_name = getattr(schema_cls, "__name__", "")
		class_mapping = {
			"RegisterUserSchema": "RegisterRequest",
			"LoginSchema": "LoginRequest",
			"RefreshTokenSchema": "RefreshTokenRequest",
			"LogoutSchema": "LogoutRequest",
			"ForgotPasswordSchema": "ForgotPasswordRequest",
			"ResetPasswordSchema": "ResetPasswordRequest",
			"SetInitialPasswordSchema": "SetInitialPasswordRequest",
			"AdminCreateUserSchema": "AdminCreateUserRequest",
			"AdminUpdateUserSchema": "AdminUpdateUserRequest",
			"AdminRolesSchema": "AdminRolesRequest",
			"AdminTemporaryPasswordSchema": "AdminTemporaryPasswordRequest",
		}
		if schema_name in NO_BODY_SCHEMAS:
			return None
		if schema_name in class_mapping:
			return class_mapping[schema_name]
		if schema_name in REQ:
			return schema_name
		if hasattr(schema_cls, "model_json_schema"):
			try:
				js = schema_cls.model_json_schema()
				DATA_SCHEMAS[schema_name] = js
				return schema_name
			except Exception:
				pass

	mapping = {
		"register_user": "RegisterRequest",
		"login": "LoginRequest",
		"refresh": "RefreshTokenRequest",
		"logout": "LogoutRequest",
		"forgot_password": "ForgotPasswordRequest",
		"reset_password": "ResetPasswordRequest",
		"set_initial_password": "SetInitialPasswordRequest",
	}
	return mapping.get(func_name)


# ---------------------------------------------------------------------------
# Build Document
# ---------------------------------------------------------------------------
def build_openapi() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
	_import_all_api_modules()

	from oan_auth_service.api.router import _exempt_paths, _rules

	paths: dict[str, Any] = {}
	seen_ops: set[tuple[str, str]] = set()

	for rule in _rules:
		# Convert Werkzeug pattern e.g. <path:area_id_or_path> or <token> to {param}
		openapi_path = re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", rule.rule)
		path_param_names = re.findall(r"<(?:\w+:)?(\w+)>", rule.rule)

		methods = [m.upper() for m in rule.methods if m.upper() not in ("HEAD", "OPTIONS")]
		endpoint_fn = rule.endpoint
		inner_fn = inspect.unwrap(endpoint_fn)

		func_name = inner_fn.__name__

		route_info = getattr(endpoint_fn, "_route", {})
		api_doc_info = getattr(endpoint_fn, "_api_doc", None) or getattr(inner_fn, "_api_doc", None) or {}

		allow_guest = route_info.get("allow_guest", False) or rule.rule in _exempt_paths
		auth = route_info.get("auth") or ("public" if allow_guest else "jwt")
		status_code = route_info.get("status", 200)

		summary = (
			route_info.get("summary")
			or api_doc_info.get("summary")
			or (inner_fn.__doc__ or "").strip().split("\n")[0]
		)
		description = (
			route_info.get("description")
			or api_doc_info.get("description")
			or route_info.get("summary")
			or summary
		)

		tag = _determine_tag(openapi_path, func_name, api_doc_info.get("tags"))
		req_schema_name = _determine_request_schema(endpoint_fn, inner_fn, func_name)
		req_schema_cls = getattr(endpoint_fn, "_request_schema", None) or getattr(
			inner_fn, "_request_schema", None
		)
		query_params = QUERY_PARAMS.get(getattr(req_schema_cls, "__name__", ""), [])
		is_admin = openapi_path.startswith("/api/v1/admin/")
		response_schema_name = _determine_response_schema(
			func_name, openapi_path, methods[0] if methods else "GET", api_doc_info.get("response_model")
		)

		for method in sorted(methods):
			op_key = (method, openapi_path)
			if op_key in seen_ops:
				continue
			seen_ops.add(op_key)

			if openapi_path not in paths:
				paths[openapi_path] = {}

			# Path parameters
			parameters: list[dict[str, Any]] = []
			for p in path_param_names:
				parameters.append(
					{
						"name": p,
						"in": "path",
						"required": True,
						"schema": S(),
						"description": f"{p.replace('_', ' ').title()} parameter",
					}
				)

			op: dict[str, Any] = {
				"tags": [tag],
				"summary": summary,
				"description": description,
				"operationId": f"{method.lower()}_{openapi_path.strip('/').replace('/', '_').replace('-', '_').replace('{', '').replace('}', '')}",
				"responses": {
					str(status_code): {
						"description": "Success",
						"content": {
							"application/json": {
								"schema": (
									REF(response_schema_name)
									if response_schema_name
									else REF("StandardErrorResponse")
								)
							}
						},
					},
					"400": {
						"description": "Validation or Client Error",
						"content": {"application/json": {"schema": REF("StandardErrorResponse")}},
					},
					"500": {
						"description": "Internal Server Error",
						"content": {"application/json": {"schema": REF("StandardErrorResponse")}},
					},
				},
			}

			if not allow_guest:
				op["responses"]["401"] = {
					"description": "Unauthorized / Authentication Required",
					"content": {"application/json": {"schema": REF("StandardErrorResponse")}},
				}

			if is_admin:
				op["responses"]["403"] = {
					"description": "Caller lacks System Manager / Administrator, or the target account is protected",
					"content": {"application/json": {"schema": REF("StandardErrorResponse")}},
				}
				if path_param_names:
					op["responses"]["404"] = {
						"description": "User not found",
						"content": {"application/json": {"schema": REF("StandardErrorResponse")}},
					}

			if method == "GET":
				parameters.extend(query_params)

			if parameters:
				op["parameters"] = parameters

			# Alternatives: a route taking both lists both.
			op["security"] = {
				"public": [],
				"api_key": [{"PartnerApiKeyAuth": []}],
				("jwt", "api_key"): [{"BearerAuth": []}, {"PartnerApiKeyAuth": []}],
			}.get(auth, [{"BearerAuth": []}])

			if method in ("POST", "PUT", "PATCH", "DELETE") and req_schema_name:
				body_schema = REQ.get(req_schema_name) or DATA_SCHEMAS.get(req_schema_name) or {}
				op["requestBody"] = {
					"required": bool(body_schema.get("required")),
					"content": {"application/json": {"schema": REF(req_schema_name)}},
				}

			paths[openapi_path][method.lower()] = op

	components_schemas: dict[str, Any] = {}
	components_schemas.update(DATA_SCHEMAS)
	components_schemas.update(REQ)
	components_schemas.update(ENVELOPES)

	doc: dict[str, Any] = {
		"openapi": "3.0.3",
		"info": {
			"title": "OAN Authentication Service API",
			"version": "1.0.0",
			"description": (
				"JWT authentication and user lifecycle service for OpenAgriNet (OAN). "
				"Provides RESTful endpoints for user registration, login, token refresh, "
				"logout, password recovery, identity introspection, metadata aggregation, and admin "
				"user and role management."
			),
			"contact": {"name": "COSS - Centre for Open Societal Systems"},
		},
		"servers": [
			{"url": "http://localhost:8000", "description": "Local Frappe Bench"},
			{"url": "https://auth.openagrinet.org", "description": "Production Auth Gateway"},
		],
		"tags": [
			{
				"name": "Authentication & Session",
				"description": "User login, registration, and token lifecycle",
			},
			{
				"name": "Password Recovery",
				"description": "Forgot password and reset flows via email or SMS OTP",
			},
			{"name": "Identity & Profile", "description": "User profile introspection and claims"},
			{"name": "System & Keys", "description": "Health check, public key discovery, and metadata"},
			{
				"name": "Admin",
				"description": "User and role management. Requires System Manager or Administrator.",
			},
		],
		"paths": paths,
		"components": {
			"securitySchemes": {
				"BearerAuth": {
					"type": "http",
					"scheme": "bearer",
					"bearerFormat": "JWT",
					"description": "Provide access token as `Bearer <token>` in the Authorization header.",
				},
				**(
					{
						"PartnerApiKeyAuth": {
							"type": "apiKey",
							"in": "header",
							"name": "Authorization",
							"description": "Format: `token <api_key>:<api_secret>` of a Frappe service user. Partners send their own key to the gateway, which checks it and rewrites the header.",
						}
					}
					if any(
						{"PartnerApiKeyAuth": []} in op.get("security", [])
						for ops in paths.values()
						for op in ops.values()
					)
					else {}
				),
			},
			"schemas": components_schemas,
		},
	}

	# Ensure any dynamically discovered tags are present in root tag list
	defined_tag_names = {t["name"] for t in doc["tags"]}
	for p_ops in paths.values():
		for op_item in p_ops.values():
			for t_name in op_item.get("tags", []):
				if t_name not in defined_tag_names:
					doc["tags"].append({"name": t_name, "description": f"Operations for {t_name}"})
					defined_tag_names.add(t_name)

	return doc, paths, components_schemas


def strip_extensions(o: Any) -> Any:
	if isinstance(o, dict):
		return {k: strip_extensions(v) for k, v in o.items() if not k.startswith("x-")}
	if isinstance(o, list):
		return [strip_extensions(v) for v in o]
	return o


def main() -> None:
	doc, paths, components_schemas = build_openapi()

	# 1. Write internal spec
	with open(INTERNAL_SPEC_OUTPUT, "w") as f:  # nosemgrep
		f.write("# OAN Authentication Service API -- OpenAPI 3.0.3 (INTERNAL)\n")
		f.write("# Carries internal vendor extensions (x-schema-confidence).\n")
		f.write("# Generated from generate_openapi_spec.py -- do not edit manually.\n")
		yaml.safe_dump(doc, f, sort_keys=False, default_flow_style=False, width=100, allow_unicode=True)

	n_paths = len(paths)
	n_ops = sum(len(v) for v in paths.values())
	print(
		f"Wrote {INTERNAL_SPEC_OUTPUT.name}: {n_paths} paths, {n_ops} operations, {len(components_schemas)} schemas",
		file=sys.stderr,
	)

	# 2. Write public spec (vendor extensions stripped)
	public_doc = publicize_spec(strip_extensions(doc), PUBLIC_SERVERS)
	with open(PUBLIC_SPEC_OUTPUT, "w") as f:  # nosemgrep
		f.write("# OAN Authentication Service API -- OpenAPI 3.0.3 (PUBLIC)\n")
		f.write("# Contract with vendor extensions removed. Generated from generate_openapi_spec.py.\n")
		yaml.safe_dump(
			public_doc, f, sort_keys=False, default_flow_style=False, width=100, allow_unicode=True
		)

	print(
		f"Wrote {PUBLIC_SPEC_OUTPUT.name}: {n_paths} paths, {n_ops} operations, {len(components_schemas)} schemas",
		file=sys.stderr,
	)


if __name__ == "__main__":
	main()
