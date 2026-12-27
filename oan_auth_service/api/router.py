"""Expose plain Python functions as REST routes on Frappe's own URL map. See docs/ARCHITECTURE.md, Routing."""

import importlib
import inspect
import threading
from collections.abc import Callable
from functools import wraps

import frappe
from werkzeug.exceptions import NotFound
from werkzeug.routing import Rule
from werkzeug.wrappers import Response

from oan_auth_service.api.middleware import (
	AUTH_API_KEY,
	AUTH_JWT,
	AUTH_KINDS,
	AUTH_PUBLIC,
	register_namespace,
)

# The namespace this app owns. Registered with the middleware, which matches
# incoming paths by longest prefix.
NAMESPACE = "/api/v1"

_rules: list[Rule] = []
_exempt_paths: set[str] = set()
# path -> roles one of which the API key's user must hold (empty: any).
_api_key_paths: dict[str, tuple[str, ...]] = {}
# Same, for paths that also take a JWT (transitional).
_jwt_or_api_key_paths: dict[str, tuple[str, ...]] = {}
# path -> (auth, roles), to refuse one path declared with two schemes.
_path_auth: dict[str, tuple[str, tuple[str, ...]]] = {}


def rest(
	path: str,
	methods: tuple[str, ...] = ("POST",),
	allow_guest: bool = False,
	status: int = 200,
	summary: str | None = None,
	description: str | None = None,
	tier: str | None = None,
	auth: str | tuple[str, ...] | None = None,
	roles: list[str] | tuple[str, ...] | None = None,
	cache_seconds: int = 0,
	security: str | None = None,
	request_types: tuple[str, ...] | None = None,
	response_types: tuple[str, ...] | None = None,
) -> Callable:
	"""Expose `fn` at `path` under one auth scheme (`jwt`, `api_key` or `public`), and return `fn` unchanged."""

	auth, roles = _resolve_auth(path, auth, allow_guest, roles)

	def decorator(fn: Callable) -> Callable:
		# The app that owns the handler, by the package it lives in.
		owner = fn.__module__.split(".")[0]

		@wraps(fn)  # gives readable debug names
		def endpoint(**path_args):
			# API_URL_MAP is shared by every site a worker serves, so these rules match
			# on sites without this app, or without the app that declared the route.
			installed = frappe.get_installed_apps()
			if "oan_auth_service" not in installed or owner not in installed:
				raise NotFound()

			params = {**frappe.form_dict, **path_args}
			filtered_args = frappe.get_newargs(fn, params)
			result = fn(**filtered_args)

			if isinstance(result, Response):
				return result

			code = frappe.local.response.pop("http_status_code", None) or status

			res = Response(
				frappe.as_json(result, indent=None),
				status=code,
				content_type="application/json",
			)
			# This service's correlation id, honoured from the caller's inbound
			# header and repeated in the envelope. Frappe's X-Frappe-Request-Id is
			# a separate, internally generated trace id.
			if req_id := getattr(frappe.local, "request_id", None):
				res.headers["X-Request-Id"] = req_id
			if cache_seconds and code < 300 and frappe.request.method == "GET":
				res.headers["Cache-Control"] = f"private, max-age={cache_seconds}"
			return res

		endpoint._route = {
			"path": path,
			"methods": tuple(m.upper() for m in methods),
			"summary": summary,
			"description": description,
			"allow_guest": auth == AUTH_PUBLIC,
			"auth": auth,
			"roles": roles,
			"status": status,
			"tier": tier,
			"security": security,
			"request_types": request_types,
			"response_types": response_types,
			# What `require_permission` guards the handler with, for the spec and the gateway.
			"permissions": tuple(getattr(fn, "required_permissions", ())),
			# What `require_capability` guards the handler with, for the spec.
			"capabilities": tuple(getattr(fn, "required_capabilities", ())),
		}
		_rules.append(Rule(path, endpoint=endpoint, methods=[m.upper() for m in methods]))
		_path_auth[path] = (auth, roles)
		if auth == AUTH_PUBLIC:
			_exempt_paths.add(path)
		elif auth == AUTH_API_KEY:
			_api_key_paths[path] = roles
		elif auth == (AUTH_JWT, AUTH_API_KEY):
			_jwt_or_api_key_paths[path] = roles
		return fn

	return decorator


def _resolve_auth(path: str, auth, allow_guest: bool, roles) -> tuple[str | tuple[str, str], tuple[str, ...]]:
	"""Validate a route's declared scheme at import time, where a mistake is cheapest.

	Returns a single scheme as a string, or `("jwt", "api_key")`, the one
	combination allowed: `public` combines with nothing.
	"""
	if allow_guest:
		if auth not in (None, AUTH_PUBLIC):
			raise ValueError(f"{path}: allow_guest=True conflicts with auth={auth!r}")
		auth = AUTH_PUBLIC
	auth = auth or AUTH_JWT
	if isinstance(auth, list | tuple):
		if len(auth) == 2 and set(auth) == {AUTH_JWT, AUTH_API_KEY}:
			auth = (AUTH_JWT, AUTH_API_KEY)
		elif len(auth) == 1:
			auth = auth[0]
		else:
			raise ValueError(f"{path}: the only combined scheme is ('jwt', 'api_key'), not {auth!r}")
	if auth != (AUTH_JWT, AUTH_API_KEY) and auth not in AUTH_KINDS:
		raise ValueError(f"{path}: auth must be one of {AUTH_KINDS}, not {auth!r}")
	roles = tuple(roles or ())
	if roles and auth not in (AUTH_API_KEY, (AUTH_JWT, AUTH_API_KEY)):
		raise ValueError(f"{path}: roles apply to routes taking an API key only")
	previous = _path_auth.get(path)
	if previous is not None and previous != (auth, roles):
		raise ValueError(f"{path}: already declared with auth={previous[0]!r}; one scheme per path")
	return auth, roles


def declared_routes(app: str) -> list[dict]:
	"""The `_route` metadata of every route declared through `rest` by a handler in package `app`.

	For an app's gateway generator: import its route modules first, since importing
	them is what declares the routes.
	"""
	return [endpoint._route for endpoint in declared_endpoints(app)]


def declared_endpoints(app: str) -> list[Callable]:
	"""The registered endpoint of every route declared by a handler in package `app`.

	Each carries its `_route`, and `__wrapped__` leads back to the handler and its
	decorators (`@validate_request`, `@api_doc`), which is what spec generation reads.
	"""
	return [rule.endpoint for rule in _rules if inspect.unwrap(rule.endpoint).__module__.split(".")[0] == app]


def prefixed(prefix: str) -> Callable:
	"""Return a `rest` bound to a path prefix, so routes group without repetition."""

	def bound(path: str, **kwargs) -> Callable:
		return rest(prefix + path, **kwargs)

	return bound


_REGISTERED = False
_REGISTRATION_LOCK = threading.Lock()


def ensure_routes_registered() -> None:
	"""`before_request` hook: add every declared rule to Frappe's URL map and claim the namespace, per worker."""
	global _REGISTERED
	if _REGISTERED:
		return

	# This runs on the first request and the dev server is threaded. Two requests
	# arriving together both found _REGISTERED unset, both walked the list, and
	# the second add raised "url rule already bound" and answered 500.
	with _REGISTRATION_LOCK:
		if _REGISTERED:
			return

		import frappe.api

		# Importing the endpoint module is what executes the `rest(...)` calls.
		from oan_auth_service.api.v1 import admin, auth, notifications

		# An unbound copy each time: a Rule binds to one map only, and another app
		# sharing this list may already have added it. Rules compare by pattern, so
		# the membership check is enough to skip those.
		for rule in _rules:
			if rule not in frappe.api.API_URL_MAP._rules:
				frappe.api.API_URL_MAP.add(rule.empty())

		# Bare paths only: the middleware already retries with the trailing slash
		# stripped, so registering both spellings would be redundant.
		register_declared_paths()
		_REGISTERED = True


def register_declared_paths(prefix: str = NAMESPACE) -> None:
	"""Register every path declared through `rest` with the middleware, by scheme. Safe to call again."""
	register_namespace(
		prefix=prefix,
		exempt_paths=sorted(_exempt_paths),
		api_key_paths=dict(_api_key_paths),
		jwt_or_api_key_paths=dict(_jwt_or_api_key_paths),
	)


def make_route_registrar(modules: list[str], prefix: str = NAMESPACE) -> Callable[[], None]:
	"""A `before_request` hook that imports `modules`, adds their rules and claims `prefix`, once per worker."""
	registered = False
	lock = threading.Lock()

	def ensure_routes_registered() -> None:
		nonlocal registered
		if registered:
			return

		# The dev server is threaded: two first requests arriving together would both
		# find `registered` unset, and the second add raises "url rule already bound".
		with lock:
			if registered:
				return

			import frappe.api

			for module in modules:
				importlib.import_module(module)

			# An unbound copy each time: a Rule binds to one map only, and another app
			# sharing this list may already have added it. Rules compare by pattern.
			for rule in _rules:
				if rule not in frappe.api.API_URL_MAP._rules:
					frappe.api.API_URL_MAP.add(rule.empty())

			register_declared_paths(prefix)
			registered = True

	return ensure_routes_registered
