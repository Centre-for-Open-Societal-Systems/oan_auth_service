"""Mirror a service role into Keycloak, so the role a user is granted there is the role Frappe knows.

A delegated login turns the token's client roles of a login option's `application` into Frappe roles of
the same name (see `iam_users.granted_roles`). The admin API creates and deletes the Frappe role; this
module creates and deletes the client role of that name in the Keycloak client of every login option.

Each login option (`OAN IAM Service`, one per realm) carries its own `admin_client_id` and
`admin_client_secret` (a Password field, encrypted at rest): a service-account client of the option's own
realm, allowed to manage clients there. Realm and Keycloak URL come from the option's `issuer`
(`https://<host>/realms/<realm>`).

An option without them is not skipped when the caller brought a bearer token that this same login option
verified: Keycloak is then asked with the caller's own token, so Keycloak enforces the caller's own
`manage-clients` right and no service account is needed. Any other option without them is skipped.
"""

import frappe
import requests
from frappe import _
from frappe.utils.password import get_decrypted_password

from oan_auth_service.api.iam_tokens import is_secure_url
from oan_auth_service.config import settings

TIMEOUT = 10


class KeycloakError(frappe.ValidationError):
	"""Keycloak could not be asked, or refused. A 502: the role was not created or deleted anywhere."""

	http_status_code = 502


def _caller_token(service) -> str | None:
	"""The caller's bearer token, if `service` (a login option) is the one that verified it.

	The token is only sent to the Keycloak of the realm that issued it. A cookie session or an API key has no
	bearer token to forward, so those callers get None.
	"""
	from oan_auth_service.api.middleware import bearer_token

	if getattr(frappe.local, "oan_auth_login_option", None) != service.key:
		return None
	return bearer_token()


def sync_role(role: str, delete: bool = False) -> list[str]:
	"""Create (or, with `delete`, remove) the client role `role` in each Keycloak client of the login options.

	Returns the `realm/client` pairs it touched. An existing role on create and a missing one on delete
	are fine, so a retry after a half-finished call is safe. Raises `KeycloakError` on any other answer.
	"""
	touched = []
	for service in settings.iam_services():
		if not (service.application and "/realms/" in (service.issuer or "")):
			continue
		secret = (
			get_decrypted_password(
				"OAN IAM Service", service.key, "admin_client_secret", raise_exception=False
			)
			if service.admin_client_id
			else None
		)
		caller = None if secret else _caller_token(service)
		if not (secret or caller):
			continue
		issuer = service.issuer.rstrip("/")
		base, realm = issuer.split("/realms/", 1)
		if not is_secure_url(base):
			raise KeycloakError(_("Keycloak URL {0} must be https.").format(base))
		application = service.application
		try:
			if secret:
				r = requests.post(
					f"{issuer}/protocol/openid-connect/token",
					data={
						"grant_type": "client_credentials",
						"client_id": service.admin_client_id,
						"client_secret": secret,
					},
					timeout=TIMEOUT,
					allow_redirects=False,
				)
				if r.status_code != 200:
					raise KeycloakError(_("Keycloak refused the admin client ({0}).").format(r.status_code))
				headers = {"Authorization": f"Bearer {r.json()['access_token']}"}
			else:
				headers = {"Authorization": f"Bearer {caller}"}
			clients = f"{base}/admin/realms/{realm}/clients"
			found = requests.get(
				clients,
				params={"clientId": application},
				headers=headers,
				timeout=TIMEOUT,
				allow_redirects=False,
			)
			if caller and found.status_code in (401, 403):
				raise KeycloakError(
					_(
						"Keycloak refused your token ({0}): you need the manage-clients role in realm {1}."
					).format(found.status_code, realm)
				)
			if found.status_code != 200 or not found.json():
				raise KeycloakError(
					_("Keycloak client {0} not found in realm {1}.").format(application, realm)
				)
			roles = f"{clients}/{found.json()[0]['id']}/roles"
			if delete:
				r = requests.delete(
					f"{roles}/{role}", headers=headers, timeout=TIMEOUT, allow_redirects=False
				)
				ok = (204, 404)
			else:
				r = requests.post(
					roles, json={"name": role}, headers=headers, timeout=TIMEOUT, allow_redirects=False
				)
				ok = (201, 409)
		except (requests.RequestException, ValueError, KeyError) as exc:
			raise KeycloakError(_("Could not reach Keycloak: {0}").format(str(exc)))
		if r.status_code not in ok:
			raise KeycloakError(_("Keycloak answered {0} for role {1}.").format(r.status_code, role))
		touched.append(f"{realm}/{application}")
	return touched
