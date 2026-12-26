"""General API utility functions, request validators, rate limiters, and error handlers."""

import inspect
import json
import math
import re
from functools import wraps
from typing import Annotated, Any

import frappe
import phonenumbers
from frappe import _
from pydantic import BaseModel, BeforeValidator, Field, TypeAdapter
from pydantic import ValidationError as PydanticValidationError
from werkzeug.wrappers import Response

from oan_auth_service.api.capabilities import has_capability
from oan_auth_service.api.field_errors import validation_codes, validation_details
from oan_auth_service.api.operational_log import auth_failure, permission_denied
from oan_auth_service.setup.install import LOGIN_EMAIL_MAX_LENGTH


class _DummyException(Exception):
	pass


class PasswordChangeRequired(frappe.AuthenticationError):
	"""Right credentials, but the password is a temporary one that must be replaced first (403)."""

	http_status_code = 403
	error_code = "PASSWORD_CHANGE_REQUIRED"


class UserNotActive(frappe.AuthenticationError):
	"""Right credentials, but the account is disabled (403). Raised only after the password is verified."""

	http_status_code = 403
	error_code = "USER_NOT_ACTIVE"


class ResponseValidationError(Exception):
	"""An endpoint returned data that does not match its `response_model`: a 500, our fault."""

	http_status_code = 500

	def __init__(self, endpoint: str, errors: list[dict]):
		self.endpoint = endpoint
		self.errors = errors
		super().__init__(f"Response validation failed for {endpoint}: {errors}")


# ---------------------------------------------------------------------------
# Password & Input Validations
# ---------------------------------------------------------------------------


def validate_password_complexity(value: str) -> str:
	"""Validate that a password meets complexity rules: at least 1 letter, 1 digit, and 1 symbol."""
	if not any(c.isalpha() for c in value):
		raise ValueError("Password must contain at least one letter.")
	if not any(c.isdigit() for c in value):
		raise ValueError("Password must contain at least one number.")
	if not any(not c.isalnum() for c in value):
		raise ValueError("Password must contain at least one special character.")
	return value


def validate_temporary_password(value: str) -> str:
	"""Rule for an admin-typed temporary password: 8+ characters, a letter and a digit."""
	if len(value) < 8:
		raise ValueError("Password must be at least 8 characters.")
	if not any(c.isalpha() for c in value) or not any(c.isdigit() for c in value):
		raise ValueError("Password must contain at least one letter and one number.")
	return value


def validate_date_string(v: str | None) -> str | None:
	"""Validate that a string represents a valid date or datetime."""
	if v:
		try:
			import datetime

			try:
				datetime.date.fromisoformat(v)
			except ValueError:
				datetime.datetime.fromisoformat(v)
		except ValueError:
			raise ValueError("Invalid date format. Expected YYYY-MM-DD or ISO 8601 string.")
	return v


def validate_email_string(v: str | None) -> str | None:
	"""Validate an email address and return it stripped and lowercased."""
	if v:
		from frappe.utils import validate_email_address

		if not validate_email_address(v):
			raise ValueError("Email address is not in a valid format.")
		v = v.strip().lower()
	return v


# Phone-only accounts recover their password by SMS, so a landline would be an
# account that can never be recovered. FIXED_LINE_OR_MOBILE covers regions (US,
# Canada) whose numbering plan does not distinguish the two.
_MOBILE_TYPES = {
	phonenumbers.PhoneNumberType.MOBILE,
	phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE,
}


def validate_mobile(v: str | None) -> str:
	"""Validate an international mobile number and return it in E.164."""
	raw = str(v or "").strip()
	try:
		parsed = phonenumbers.parse(raw, None)
	except phonenumbers.NumberParseException:
		parsed = None

	if parsed is None or phonenumbers.number_type(parsed) not in _MOBILE_TYPES:
		raise ValueError(_("Enter a valid mobile number in international format, e.g. +251911223344"))

	return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)


def validate_phone_string(v: str | None) -> str | None:
	"""`validate_mobile` for an optional field: None and "" pass through."""
	return validate_mobile(v) if v else v


def split_phone_number(
	phone_str: str | None, default_region: str | None = None
) -> tuple[str | None, str | None]:
	"""Decompose an E.164 or national phone string into (country_code, national_number) via libphonenumber.

	Returns (country_code, national_number) if valid, or (None, None) if invalid or unparseable.
	"""
	if not phone_str or not str(phone_str).strip():
		return None, None
	raw = str(phone_str).strip()
	try:
		candidate = raw if raw.startswith("+") else (f"+{raw}" if not default_region else raw)
		parsed = phonenumbers.parse(candidate, default_region if not raw.startswith("+") else None)
		if phonenumbers.is_valid_number(parsed):
			# national_significant_number keeps a leading zero that belongs to the
			# number (Italian `06…`); `parsed.national_number` is an int and drops it.
			return f"+{parsed.country_code}", phonenumbers.national_significant_number(parsed)
	except Exception:
		pass
	return None, None


def assemble_phone_number(phone: str | None, country_code: str | None = None) -> str | None:
	"""Join a split country code and national number into `+<cc><national>`; no validity check."""
	if not phone or not str(phone).strip():
		return None
	raw_phone = str(phone).strip()
	if not country_code:
		return raw_phone
	cc_digits = re.sub(r"\D", "", str(country_code))
	national_digits = re.sub(r"\D", "", raw_phone)
	return f"+{cc_digits}{national_digits}"


SafeDate = Annotated[str | None, BeforeValidator(validate_date_string)]
SafeEmail = Annotated[str | None, BeforeValidator(validate_email_string)]
# An email an account signs in with: SafeEmail capped at the stored length. The cap sits
# on the str, ahead of the validator: on `str | None`, or after a validator, pydantic
# reports it as a list limit ("at most 140 items") instead of a character limit.
LoginEmail = (
	Annotated[str, Field(max_length=LOGIN_EMAIL_MAX_LENGTH), BeforeValidator(validate_email_string)] | None
)
RequiredEmail = Annotated[str, BeforeValidator(validate_email_string)]
SafePhone = Annotated[str | None, BeforeValidator(validate_phone_string)]
RequiredPhone = Annotated[str, BeforeValidator(validate_mobile)]


# ---------------------------------------------------------------------------
# Rate Limiting
# ---------------------------------------------------------------------------


def incr_counter(key: str, window: int) -> int:
	"""Atomically add one to a Redis counter and return the new count.

	The window starts at the first increment and is not extended by later ones.
	Concurrent callers each get a distinct count, unlike a read-then-set.
	"""
	# Raw pipeline ops skip Frappe's `{db_name}|` key prefix, so build the key the same way.
	redis_key = frappe.cache.make_key(key)
	pipeline = frappe.cache.pipeline()
	pipeline.incr(redis_key)
	pipeline.expire(redis_key, window, nx=True)
	count, _expired = pipeline.execute()
	return count


def check_rate_limit(key: str, limit: int, window: int):
	"""Allow `limit` calls per `window` seconds for `key`, then answer 429."""
	if incr_counter(key, window) > limit:
		raise frappe.TooManyRequestsError(_("Rate limit exceeded. Try again later."))


def rate_limit_per_user(limit: int, window: int, name: str | None = None):
	"""Rate limit an authenticated endpoint per session user. Place it under `@handle_api_errors`."""

	def decorator(fn):
		bucket = name or f"{fn.__module__}.{fn.__qualname__}"

		@wraps(fn)
		def wrapper(*args, **kwargs):
			check_rate_limit(f"oan_auth:user:{bucket}:{frappe.session.user}", limit=limit, window=window)
			return fn(*args, **kwargs)

		return wrapper

	return decorator


# ---------------------------------------------------------------------------
# Decorators: Schema Validation & Role Guard
# ---------------------------------------------------------------------------


def validate_request(schema: type[BaseModel], exclude_unset: bool = False):
	"""Validate request inputs against a pydantic schema; failures answer 400 `VALIDATION_ERROR`."""

	def decorator(func):
		@wraps(func)
		def wrapper(*args, **kwargs):
			sig = inspect.signature(func)
			bound = sig.bind_partial(*args, **kwargs)
			bound.apply_defaults()

			params = {}
			for k, v in bound.arguments.items():
				if k == "kwargs" and isinstance(v, dict):
					params.update(v)
				else:
					params[k] = v
			params.pop("cmd", None)

			try:
				validated = schema(**params)
			except PydanticValidationError as e:
				errors = validation_details(e, schema)

				frappe.response["http_status_code"] = 400
				frappe.local.message_log = []
				return error_response(
					message=_("Validation failed"),
					code="VALIDATION_ERROR",
					details=errors,
					field_codes=validation_codes(e),
				)

			validated_dict = validated.model_dump(exclude_unset=exclude_unset)
			return func(**validated_dict)

		wrapper._request_schema = schema
		wrapper.__pydantic_schema__ = schema
		return wrapper

	return decorator


def api_doc(
	summary: str | None = None,
	description: str | None = None,
	tags: list[str] | None = None,
	response_model: Any = None,
	deprecated: bool = False,
):
	"""Attach OpenAPI metadata to an endpoint and enforce `response_model`. Place it below `@handle_api_errors`."""
	adapter = TypeAdapter(response_model) if response_model is not None else None

	def decorator(func):
		@wraps(func)
		def wrapper(*args, **kwargs):
			res = func(*args, **kwargs)
			if adapter is None:
				return res

			# The payload is re-serialised through the model, so a field it does not declare is
			# dropped: a password hash, a reset key or an internal user id added to a return
			# dict cannot leak through an endpoint that declares its shape.
			if isinstance(res, dict) and res.get("status") == "error":
				# Error envelopes are shaped by `error_response`, not by the model.
				return res
			enveloped = isinstance(res, dict) and "data" in res
			payload = res["data"] if enveloped else res
			if payload is None:
				return res

			try:
				validated = adapter.validate_python(payload)
			except PydanticValidationError as e:
				raise ResponseValidationError(func.__name__, e.errors()) from e

			dumped = adapter.dump_python(validated, mode="json")
			return {**res, "data": dumped} if enveloped else dumped

		wrapper._api_doc = {
			"summary": summary,
			"description": description,
			"tags": tags,
			"response_model": response_model,
			"deprecated": deprecated,
		}
		return wrapper

	return decorator


def require_role(roles: list[str]):
	"""Decorator that enforces the caller holds at least one of `roles`."""

	def decorator(fn):
		@wraps(fn)
		def wrapper(*args, **kwargs):
			# Cached per user and cleared when the user's roles change.
			if not set(roles) & set(frappe.get_roles(frappe.session.user)):
				roles_str = ", ".join(roles)
				frappe.throw(_("Only {0} can perform this action.").format(roles_str), frappe.PermissionError)
			return fn(*args, **kwargs)

		return wrapper

	return decorator


# Doctypes whose meta keeps its standard rules whatever `Custom DocPerm` holds.
_STANDARD_PERMISSIONS_ONLY = frozenset({"DocType", "DocField", "DocPerm", "Custom DocPerm"})


def require_rule(doctype: str, ptype: str):
	"""Reject the call unless a role the caller holds grants `ptype` on `doctype` outright (no owner/permlevel rules)."""

	def decorator(fn):
		@wraps(fn)
		def wrapper(*args, **kwargs):
			if frappe.session.user != "Administrator":
				roles = set(frappe.get_roles(frappe.session.user))
				if doctype in _STANDARD_PERMISSIONS_ONLY:
					rules = [
						*frappe.get_meta(doctype).permissions,
						*frappe.get_all("Custom DocPerm", filters={"parent": doctype}, fields=["*"]),
					]
				else:
					rules = frappe.get_meta(doctype).permissions
				if not any(
					r.role in roles and not r.permlevel and not r.if_owner and r.get(ptype) for r in rules
				):
					frappe.throw(
						_("Only a role with {0} permission on {1} can perform this action.").format(
							ptype, doctype
						),
						frappe.PermissionError,
					)
			return fn(*args, **kwargs)

		return wrapper

	return decorator


def require_permission(doctype: str, *ptypes: str, doc: str | None = None, hide_denied: bool = False):
	"""Reject the call unless the caller holds every `ptype` on `doctype` through DocPerm.

	Name one permission type, or several to require them all (`"create", "write"`).

	With `doc`, the name of the handler argument that carries a record's id (a path
	argument such as `lead_id`), the check is made on that record, so the app's
	record-level permission hooks (bank scoping, say) apply:

		@require_permission("A2C Lead", "read", doc="lead_id")

	A record that does not exist raises DoesNotExistError, as `frappe.has_permission`
	does. When the argument is not passed, the doctype-level check is made.

	With `hide_denied`, a record the caller may not have is answered as one that does not
	exist (DoesNotExistError, a 404) instead of PermissionError (a 403), so the answer does
	not tell a caller which ids exist. It applies only to a record check; it is off by
	default, so an endpoint says when it wants it.

	A refusal is written to the operational log as `security.permission_denied` (who, which
	permission, on what) before it is raised, whichever way the caller is answered.

	The requirement is also recorded on the function as `required_permissions`, which
	`rest` reads into the route's metadata (and the OpenAPI spec lists), so the decorator is
	the one place it is written.

	Without `doc` this is the doctype-level check only. Row-level access still comes
	from the app's permission hooks when the handler loads the document.
	"""
	if not ptypes:
		raise TypeError("require_permission needs at least one permission type")
	requirement = {"doctype": doctype, "permissions": list(ptypes), "record": doc, "hide_denied": hide_denied}

	def decorator(fn):
		signature = inspect.signature(fn)

		@wraps(fn)
		def wrapper(*args, **kwargs):
			record = None
			if doc:
				# A keyword is the usual case (the router passes path arguments by name,
				# and handlers take `**kwargs`); a named positional parameter also works.
				record = kwargs.get(doc) or signature.bind_partial(*args, **kwargs).arguments.get(doc)
			record_args = {"doc": record} if record else {}
			for ptype in ptypes:
				try:
					frappe.has_permission(doctype, ptype, throw=True, **record_args)
				except frappe.PermissionError:
					permission_denied(doctype, ptype, record)
					if hide_denied and record:
						raise frappe.DoesNotExistError(
							_("{0} {1} not found").format(_(doctype), record)
						) from None
					raise
			return fn(*args, **kwargs)

		# After `wraps`, which copied what an inner guard recorded: stacked guards add up.
		wrapper.required_permissions = (*getattr(fn, "required_permissions", ()), requirement)
		return wrapper

	return decorator


def require_capability(name: str):
	"""Reject the call unless the caller holds the capability `name` (see `api/capabilities.py`).

	A refusal is written to the operational log as `security.permission_denied`. The name is
	recorded on the function as `required_capabilities`, which `rest` reads into the route's
	metadata and the OpenAPI spec lists.

	It gates the operation as a whole. Record-level access is still `require_permission`'s and
	the app's permission hooks'.
	"""

	def decorator(fn):
		@wraps(fn)
		def wrapper(*args, **kwargs):
			if not has_capability(name, frappe.session.user):
				permission_denied("capability", name)
				frappe.throw(_("You do not have access to this action."), frappe.PermissionError)
			return fn(*args, **kwargs)

		wrapper.required_capabilities = (*getattr(fn, "required_capabilities", ()), name)
		return wrapper

	return decorator


# ---------------------------------------------------------------------------
# Multi-value Parsing & Datetime Helpers
# ---------------------------------------------------------------------------


def match_allowed_tokens(text: str, allowed: set | list | tuple, strict: bool = True) -> list[str] | None:
	"""Split comma-separated `text`, keeping `allowed` values that contain commas intact."""
	if not text:
		return []
	allowed_sorted = sorted({str(a).strip() for a in allowed if str(a).strip()}, key=len, reverse=True)
	tokens = []
	remaining = text.strip()
	while remaining:
		for item_str in allowed_sorted:
			if remaining == item_str:
				tokens.append(item_str)
				remaining = ""
				break
			if remaining.startswith(item_str):
				rest = remaining[len(item_str) :].lstrip()
				if rest.startswith(","):
					tokens.append(item_str)
					remaining = rest[1:].lstrip()
					break
		else:
			if strict:
				return None
			token, _sep, remaining = remaining.partition(",")
			token = token.strip()
			if token:
				tokens.append(token)
			remaining = remaining.lstrip()
	return tokens


def parse_multi_value(value, allowed=None) -> list[str]:
	"""Split a single value or comma-separated string into a de-duplicated list."""
	if value is None:
		return []
	if isinstance(value, (list, tuple, set)):
		requested = [str(v).strip() for v in value]
	else:
		v_str = str(value).strip()
		if not v_str:
			return []
		if v_str.startswith("[") and v_str.endswith("]"):
			try:
				parsed = frappe.parse_json(v_str)
				requested = [str(v).strip() for v in parsed] if isinstance(parsed, list) else [v_str]
			except Exception:
				requested = [v.strip() for v in v_str.split(",")]
		elif allowed is not None and v_str in allowed:
			requested = [v_str]
		elif allowed is not None:
			matched_tokens = match_allowed_tokens(v_str, allowed)
			if matched_tokens is not None:
				requested = matched_tokens
			else:
				requested = [v.strip() for v in v_str.split(",")]
		else:
			requested = [v.strip() for v in v_str.split(",")]
	seen = set()
	result = []
	for v in requested:
		if not v or v in seen:
			continue
		if allowed is not None and v not in allowed:
			allowed_list = ", ".join(str(a) for a in allowed)
			frappe.throw(
				_("Invalid value '{0}'. Allowed values: {1}").format(v, allowed_list), frappe.ValidationError
			)
		seen.add(v)
		result.append(v)
	return result


def to_tz_aware_iso(dt) -> str | None:
	"""Convert a naive Frappe datetime (stored in the system timezone) to an ISO 8601 UTC string ending in `Z`.

	Microseconds are kept: cursors are built from this string and compared back against the stored value."""
	if not dt:
		return None
	from datetime import UTC

	import pytz
	from frappe.utils import get_datetime, get_system_timezone

	dt_obj = get_datetime(dt)
	system_tz = pytz.timezone(get_system_timezone())
	utc = system_tz.localize(dt_obj).astimezone(UTC)
	return utc.isoformat().replace("+00:00", "Z")


def from_tz_aware_iso(value):
	"""Convert an ISO 8601 string (tz-aware or naive) into a naive datetime in system timezone."""
	if not value:
		return None
	import pytz
	from frappe.utils import get_datetime, get_system_timezone

	if isinstance(value, str):
		from datetime import datetime

		try:
			dt_obj = datetime.fromisoformat(value)
		except ValueError:
			return get_datetime(value)
	else:
		dt_obj = value

	if dt_obj.tzinfo is not None:
		system_tz = pytz.timezone(get_system_timezone())
		dt_obj = dt_obj.astimezone(system_tz).replace(tzinfo=None)
	return dt_obj


# ---------------------------------------------------------------------------
# Message Extraction & Error Envelopes
# ---------------------------------------------------------------------------


def extract_message_from_str(val: str | None) -> str | None:
	"""Extract plain message string from possible json, ast, or html formatted text."""
	if not val:
		return val

	if isinstance(val, str) and val.startswith("{") and val.endswith("}"):
		try:
			parsed = json.loads(val)
			if isinstance(parsed, dict) and "message" in parsed:
				val = str(parsed["message"])
		except Exception:
			frappe.logger().debug("Could not parse message payload; returning raw value")

	if isinstance(val, str) and "<" in val and ">" in val:
		val = re.sub(r"<[^>]+>", "", val).strip()

	return val


# ---------------------------------------------------------------------------
# Pagination
# ---------------------------------------------------------------------------


class PageParams(BaseModel):
	"""Page window for list endpoints. Subclass it in a list schema to add filters."""

	page: int = Field(default=1, ge=1, description="Page number, 1-indexed")
	page_size: int = Field(default=20, ge=1, le=100, description="Items per page")

	@property
	def start(self) -> int:
		return (self.page - 1) * self.page_size


def page_meta(total_count: int, page: int, page_size: int) -> dict:
	"""The `pagination` block of a list response, for `success_response(pagination=...)`."""
	total_pages = math.ceil(total_count / page_size) if total_count > 0 and page_size > 0 else 1
	return {
		"page": page,
		"page_size": page_size,
		"total_count": total_count,
		"total_pages": total_pages,
		"has_next": page < total_pages,
		"has_prev": page > 1,
	}


def success_response(data=None, message="Success", meta=None, pagination=None) -> dict:
	"""Developer-facing payload builder for standardized success responses."""
	return {
		"data": data,
		"message": message,
		"meta": meta,
		"pagination": pagination,
	}


def error_response(
	message: str,
	code: str = "GENERIC_ERROR",
	details: dict | None = None,
	meta: dict | None = None,
	field_codes: dict | None = None,
) -> dict:
	"""Format the JSON error envelope, with request_id, metadata and per-field `field_codes` on validation failures."""
	clean_message = extract_message_from_str(message) if isinstance(message, str) else str(message)
	res = {
		"status": "error",
		"message": clean_message,
		"code": code,
		"details": details or {},
		"meta": meta or {},
	}
	if field_codes:
		res["field_codes"] = field_codes
	req_id = getattr(frappe.local, "request_id", None)
	if req_id:
		res["request_id"] = req_id
	# For the request log, which would otherwise have to read it back out of the response body.
	frappe.local.oan_error_code = code
	return res


def _resolve_version_meta(func, explicit_meta: dict | None = None) -> dict:
	"""Dynamically resolve the API version_meta from the caller's package if not explicitly provided."""
	auto_meta = {}
	mod_name = getattr(func, "__module__", "")

	if ".api." in mod_name:
		try:
			parts = mod_name.split(".api.")
			base_pkg = parts[0] + ".api"
			# A handler outside a `v1` package names its version with an `api_version` attribute.
			ver_candidate = getattr(func, "api_version", None) or parts[1].split(".")[0]

			import importlib

			# nosemgrep: non-literal-import, python.lang.security.audit.non-literal-import.non-literal-import
			api_mod = importlib.import_module(base_pkg)
			version_meta_fn = getattr(api_mod, "version_meta", None)
			if callable(version_meta_fn):
				auto_meta = version_meta_fn(ver_candidate)
			else:
				auto_meta = {"api_version": ver_candidate}
		except Exception:
			auto_meta = {}

	if explicit_meta and isinstance(explicit_meta, dict):
		return {**auto_meta, **explicit_meta}
	return auto_meta


# Frappe already carries the exception -> status mapping we need: every class in
# frappe/exceptions.py declares `http_status_code`, and frappe/app.py's own
# handle_exception() reads it with getattr(e, "http_status_code", 500). Deriving
# the status the same way — instead of hand-listing exception types — keeps this
# decorator correct for exception types it was never written against.
_CONSTRAINT_ERRORS = tuple(
	exc
	for exc in (
		getattr(frappe, "MandatoryError", None),
		getattr(frappe, "UniqueValidationError", None),
		getattr(frappe, "DuplicateEntryError", None),
		getattr(frappe, "DataError", None),
	)
	if exc is not None
) or (_DummyException,)

# Stable, caller-facing vocabulary. Consumers branch on these strings, so they are
# part of the API contract — add cases here rather than inventing codes at throw sites.
_ERROR_CODES = {
	400: "VALIDATION_ERROR",
	401: "AUTHENTICATION_ERROR",
	403: "PERMISSION_DENIED",
	404: "NOT_FOUND",
	409: "DUPLICATE_ENTRY",
	429: "RATE_LIMIT_EXCEEDED",
	500: "INTERNAL_ERROR",
	502: "BAD_GATEWAY",
	503: "SERVICE_UNAVAILABLE",
}


def error_code_for(status: int) -> str:
	"""The envelope `code` for an HTTP `status`."""
	return _ERROR_CODES.get(status, "INTERNAL_ERROR" if status >= 500 else "GENERIC_ERROR")


_DEFAULT_MESSAGES = {
	400: "Validation Error",
	401: "Authentication failed",
	403: "Permission denied",
	404: "Resource not found",
	409: "Duplicate entry",
	429: "Rate limit exceeded",
}


def handle_api_errors(func):
	"""Wrap an endpoint's result or exception in the standard JSON envelope. See docs/ARCHITECTURE.md, Request pipeline."""

	@wraps(func)
	def wrapper(*args, **kwargs):
		try:
			res = func(*args, **kwargs)

			if isinstance(res, Response):
				return res

			if getattr(frappe.local, "response", None) and frappe.local.response.get("type") == "download":
				return res

			if isinstance(res, dict) and res.get("status") == "error":
				return res

			message = "Success"
			pagination = None
			meta = None
			data = res

			if isinstance(res, dict) and ("data" in res or "message" in res):
				data = res.get("data", res if "data" not in res else None)
				message = res.get("message", "Success")
				pagination = res.get("pagination")
				meta = res.get("meta")

			envelope = {
				"status": "success",
				"message": extract_message_from_str(message) if isinstance(message, str) else str(message),
				"data": data,
				"meta": _resolve_version_meta(func, meta) or {},
			}
			request_id = getattr(frappe.local, "request_id", None)
			if request_id:
				envelope["request_id"] = request_id
			if pagination:
				envelope["pagination"] = pagination
			return envelope

		except Exception as e:
			# An envelope is returned instead of letting the exception escape, so Frappe would
			# commit the request transaction as usual and leave the earlier writes of a
			# multi-write endpoint behind. Roll back before `frappe.log_error`, whose own
			# insert would otherwise be discarded with everything else.
			try:
				frappe.db.rollback()
			except Exception:
				frappe.logger().debug("Rollback failed or no active transaction")

			status = getattr(e, "http_status_code", None)
			if status is None:
				# The `validate_*_string` helpers raise plain ValueError so they can double as
				# pydantic BeforeValidators; those are caller input errors, not server faults.
				status = 400 if isinstance(e, ValueError) else 500
			elif status == 417:
				# Frappe maps ValidationError to 417 Expectation Failed, which is not what the
				# status means and not what consumers of this envelope have ever received.
				status = 400
			# An exception that names its own code is written for the caller, so its message
			# is safe to show even on a 5xx (a missing signing key, say).
			own_code = getattr(e, "error_code", None)
			code = own_code or error_code_for(status)

			# Log server faults, plus constraint errors: those are 4xx to the caller
			# but usually signal a schema or race problem worth investigating.
			if status >= 500 or isinstance(e, _CONSTRAINT_ERRORS):
				log_title = ("API Error" if status >= 500 else "DB/Constraint Error") + f" | {func.__name__}"
				frappe.log_error(
					title=log_title,
					message=json.dumps(
						{
							"request_id": getattr(frappe.local, "request_id", None),
							"endpoint": func.__name__,
							"user": frappe.session.user if frappe.session else None,
							"traceback": frappe.get_traceback(),
							"exception": str(e),
						},
						indent=2,
					),
				)

			details = field_codes = None
			if isinstance(e, PydanticValidationError):
				# The request schema is known only when the handler is wrapped the other way
				# round; otherwise labels are the field names spelled out.
				message = _("Validation failed")
				details = validation_details(e, getattr(func, "_request_schema", None))
				field_codes = validation_codes(e)
			elif status >= 500 and not own_code:
				# A 5xx message can carry internals (SQL, paths), so it is never echoed.
				message = _("An unexpected error occurred")
			else:
				# The message log holds what Frappe's own `throw` calls recorded; it wins over the
				# exception text.
				logged = [
					extract_message_from_str(m)
					if isinstance(m, str)
					else (m.get("message") or str(m) if isinstance(m, dict) else str(m))
					for m in getattr(frappe.local, "message_log", [])
				]
				if logged:
					message = " | ".join(m for m in logged if m)
				else:
					first = e.args[0] if e.args else str(e)
					if isinstance(first, dict):
						first = first.get("message") or str(first)
					message = extract_message_from_str(str(first)) or _(
						_DEFAULT_MESSAGES.get(status, "Request could not be processed")
					)
				details = getattr(e, "details", None)

			# A refused credential is logged where it is decided; the middleware records the
			# ones it refuses itself.
			if status == 401 or isinstance(e, UserNotActive):
				auth_failure(message)

			frappe.local.message_log = []
			frappe.response["http_status_code"] = status
			return error_response(
				message, code, details=details, meta=_resolve_version_meta(func), field_codes=field_codes
			)

	return wrapper
