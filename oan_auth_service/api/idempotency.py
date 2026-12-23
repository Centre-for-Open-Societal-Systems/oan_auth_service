"""`@idempotent`: make an endpoint safe to retry through the `Idempotency-Key` header.

Keep it innermost, under `@handle_api_errors`. See docs/ARCHITECTURE.md, Idempotency.
"""

import hashlib
import json
import re
import time
from collections.abc import Callable
from functools import wraps

import frappe
from frappe import _
from frappe.utils.password import decrypt, encrypt

from oan_auth_service.oan_auth.doctype.oan_idempotency_key.oan_idempotency_key import set_lock_wait

HEADER = "Idempotency-Key"
DOCTYPE = "OAN Idempotency Key"
_KEY = re.compile(r"[A-Za-z0-9._:\-]{8,128}")
_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# How long a retry waits for a request still running before it gets 409.
IN_FLIGHT_WAIT = 1
_SAVEPOINT = "oan_idempotency_key"


class IdempotencyKeyInvalid(frappe.ValidationError):
	http_status_code = 400


class IdempotencyKeyReused(frappe.ValidationError):
	http_status_code = 422


class IdempotencyConflict(frappe.ValidationError):
	http_status_code = 409


def idempotent(fn: Callable | None = None, *, required: bool = False) -> Callable:
	"""Make `fn` run at most once per `Idempotency-Key`. `required=True` refuses a request without one."""

	def decorator(fn: Callable) -> Callable:
		@wraps(fn)
		def wrapper(*args, **kwargs):
			request = getattr(frappe.local, "request", None)
			if request is None or request.method not in _METHODS:
				return fn(*args, **kwargs)

			key = request.headers.get(HEADER)
			if not key:
				if required:
					_observe("key_required")
					raise IdempotencyKeyInvalid(_("The Idempotency-Key header is required."))
				return fn(*args, **kwargs)
			if not _KEY.fullmatch(key):
				_observe("invalid_key")
				raise IdempotencyKeyInvalid(_("Idempotency-Key must be 8 to 128 letters, digits or . _ : -"))

			caller = frappe.session.user
			if caller == "Guest":
				caller = f"Guest@{getattr(frappe.local, 'request_ip', '')}"
			name = hashlib.sha256(f"{caller}|{request.method}|{request.path}|{key}".encode()).hexdigest()
			fingerprint = hashlib.sha256(request.get_data(cache=True) or b"").hexdigest()

			doc = frappe.get_doc(
				{
					"doctype": DOCTYPE,
					"key_hash": name,
					"method": request.method,
					"path": request.path,
					"fingerprint": fingerprint,
				}
			)
			# The unique insert waits for the lock of a running request. Keep that wait short
			# for this statement, then put the session's own value back. A key already taken
			# by a finished request is replayed; one held by a request still running after
			# `IN_FLIGHT_WAIT` seconds is a conflict.
			previous = set_lock_wait(IN_FLIGHT_WAIT)
			frappe.db.savepoint(_SAVEPOINT)
			try:
				doc.insert(ignore_permissions=True)
			except frappe.DuplicateEntryError, frappe.UniqueValidationError:
				# On Postgres the failed insert aborts the whole transaction, and the replay's
				# read would fail with it. Undo only the insert, and its "already exists" message.
				frappe.db.rollback(save_point=_SAVEPOINT)
				frappe.local.message_log = []
				return _replay(name, fingerprint)
			except frappe.QueryTimeoutError:
				_observe("in_progress", name)
				raise IdempotencyConflict(
					_("A request with this Idempotency-Key is still running. Retry in a moment.")
				) from None
			finally:
				set_lock_wait(previous)

			started = time.monotonic()
			result = fn(*args, **kwargs)
			status = int(frappe.response.get("http_status_code") or 200)
			duration_ms = int((time.monotonic() - started) * 1000)
			if status >= 400:
				# Returned and not raised, so nothing rolls the reservation back.
				frappe.db.delete(DOCTYPE, {"name": name})
				_observe("released", name, status=status, duration_ms=duration_ms)
				return result
			frappe.db.set_value(
				DOCTYPE,
				name,
				{"status_code": status, "response": encrypt(frappe.as_json(result, indent=None))},
				update_modified=False,
			)
			_observe("first", name, status=status, duration_ms=duration_ms)
			return result

		return wrapper

	return decorator(fn) if fn else decorator


def _replay(name: str, fingerprint: str):
	# A locking read sees the latest committed row, which a plain read in this
	# transaction's snapshot may not.
	row = frappe.db.get_value(
		DOCTYPE, name, ["fingerprint", "status_code", "response"], as_dict=True, for_update=True
	)
	if row is None:
		# Released between the failed insert and this read: the caller retries.
		raise IdempotencyConflict(_("A request with this Idempotency-Key was just released. Retry."))
	if row.fingerprint != fingerprint:
		_observe("mismatch", name)
		raise IdempotencyKeyReused(_("This Idempotency-Key was used with a different request."))
	if row.response is None:
		# Committed before the endpoint finished, by an explicit commit in its code.
		_observe("in_progress", name)
		raise IdempotencyConflict(_("A request with this Idempotency-Key is in progress."))

	frappe.response["http_status_code"] = row.status_code or 200
	frappe.local.response_headers.set("Idempotency-Replayed", "true")
	_observe("replay", name, status=row.status_code)
	return json.loads(decrypt(row.response))


def _observe(outcome: str, name: str | None = None, **fields) -> None:
	"""Log one decision, and add it to the request's monitor record. Never the raw key or the path."""
	rule = getattr(frappe.request, "url_rule", None)
	entry = {
		"outcome": outcome,
		"route": getattr(rule, "rule", None) or "unknown",
		"method": getattr(frappe.request, "method", None),
		**({"key": name[:8]} if name else {}),
		**fields,
	}
	frappe.logger("oan_idempotency", allow_site=True).info(entry)
	try:
		from frappe.monitor import add_data_to_monitor

		add_data_to_monitor(idempotency=outcome)
	except Exception:
		pass
