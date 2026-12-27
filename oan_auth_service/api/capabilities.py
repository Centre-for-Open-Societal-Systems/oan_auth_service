"""Named yes/no facts about a user that DocPerm cannot express, derived from an app's own records.

An app registers them in its `hooks.py`:

	oan_auth_capabilities = {"<app>.<name>": "dotted.path.to.predicate"}

A predicate takes the user id and returns a bool. `GET /api/v1/auth/me` lists each one that
holds as `capability:<app>.<name>` among `permissions`, and `require_capability` refuses the
call to a user who does not hold it.
"""

import frappe
from frappe.utils.caching import request_cache

HOOK = "oan_auth_capabilities"
PREFIX = "capability:"


@request_cache
def has_capability(name: str, user: str) -> bool:
	"""Whether `user` holds `name`. An unregistered name or a failing predicate is False."""
	paths = (frappe.get_hooks(HOOK) or {}).get(name)
	if not paths:
		frappe.log_error(title=f"Unknown capability: {name}")
		return False
	try:
		return bool(frappe.get_attr(paths[-1])(user))
	except Exception:
		frappe.log_error(title=f"Capability predicate failed: {name}", message=frappe.get_traceback())
		return False


def collect_capabilities(user: str) -> list[str]:
	"""Sorted `capability:<name>` strings for every registered capability `user` holds."""
	# `get_hooks` answers {} for a dict hook and [] for one no app declares.
	registered = frappe.get_hooks(HOOK) or {}
	return sorted(f"{PREFIX}{name}" for name in registered if has_capability(name, user))
