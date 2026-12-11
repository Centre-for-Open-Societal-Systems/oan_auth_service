"""Test helpers shared by every app that depends on oan_auth_service. See docs/ARCHITECTURE.md, Testing helpers."""

import json as jsonlib

import frappe
import frappe.api
from werkzeug.exceptions import HTTPException
from werkzeug.test import EnvironBuilder
from werkzeug.wrappers import Request, Response

from oan_auth_service.api import tokens
from oan_auth_service.api.middleware import validate_jwt_request


def dispatch_request(request: Request) -> Response:
	"""Run `request` through the registered routes the way the app server would. Authentication is the middleware's."""
	try:
		endpoint, path_args = frappe.api.API_URL_MAP.bind_to_environ(request.environ).match(
			request.path, method=request.method
		)
	except HTTPException as e:
		return e.get_response(request.environ)

	return endpoint(**path_args)


def api_request(
	dispatch,
	method: str,
	path: str,
	json: dict | None = None,
	query: dict | None = None,
	user: str | None = None,
	token: str | None = None,
	headers: dict | None = None,
) -> Response:
	"""Send one request through the JWT middleware and `dispatch`, as the gateway would."""
	request_headers = dict(headers or {})
	if user and not token:
		# The site needs JWT key material, as `oan_auth_service.tests.utils.configured_keys` provides.
		token, _ttl = tokens.issue_access_token(user, tokens.resolve_roles(user))
	if token:
		request_headers["Authorization"] = f"Bearer {token}"

	builder = EnvironBuilder(
		path=path,
		method=method.upper(),
		json=json,
		query_string=query,
		headers=request_headers,
	)
	request = Request(builder.get_environ())

	previous_user = frappe.session.user
	frappe.set_user("Guest")  # nosemgrep: frappe-semgrep-rules.rules.security.frappe-setuser
	frappe.local.request = request
	frappe.local.request_ip = "127.0.0.1"
	frappe.local.form_dict = frappe._dict({**(query or {}), **(json or {})})
	frappe.local.response = frappe._dict({})
	try:
		try:
			validate_jwt_request(request)
		except Exception as exc:
			# What Frappe's `handle_exception` would send for an error raised by the middleware.
			body = {"status": "error", "message": str(exc), "code": type(exc).__name__}
			return Response(
				jsonlib.dumps(body),
				status=getattr(exc, "http_status_code", None) or 500,
				mimetype="application/json",
			)
		return dispatch(request)
	finally:
		frappe.set_user(previous_user)  # nosemgrep: frappe-semgrep-rules.rules.security.frappe-setuser
