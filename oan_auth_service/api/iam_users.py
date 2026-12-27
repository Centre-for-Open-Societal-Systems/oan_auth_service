"""Local `User` records for people who sign in through an OpenG2P IAM service.

See docs/ARCHITECTURE.md, Delegated IAM login.
"""

import hashlib
import re
from datetime import date, datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import frappe

from oan_auth_service.api.tokens import TokenError
from oan_auth_service.api.user_image import sync_user_image
from oan_auth_service.setup.install import DA_REGISTRY_ID_FIELD

DELEGATED_USER_DOMAIN = "iam.internal"

# Consumer apps list functions under this hook to act on a delegated login.
LOGIN_HOOK = "oan_auth_on_delegated_login"


# Never granted by a login option, whether as a default role or by IAM's token roles:
# `default_roles` go to anyone the provider authenticates, and IAM's role names are
# used as-is, so a privileged role of that name would make its holder an admin here.
REFUSED_ROLES = frozenset({"System Manager", "Administrator", "Guest", "All", "Desk User"})


class LoginDenied(Exception):
	"""Raised by an `oan_auth_on_delegated_login` hook to refuse the login with a 403."""

	def __init__(self, reason: str = "Login denied"):
		super().__init__(reason)
		self.reason = reason


def user_name_for_sub(sub: str, login_option: str) -> str:
	digest = hashlib.sha256(f"{login_option}:{sub}".encode()).hexdigest()[:32]
	return f"{digest}@{DELEGATED_USER_DOMAIN}"


def is_delegated_user(user: str | None) -> bool:
	"""Whether `user` was provisioned by delegated login and must stay passwordless."""
	return bool(user) and user.endswith(f"@{DELEGATED_USER_DOMAIN}")


def resolve_user(principal: dict, service) -> str:
	"""Return the local `User` for an IAM `principal` of login option `service`, creating it on first login."""
	sub = principal.get("sub")
	if not sub or not isinstance(sub, str):
		raise TokenError("Principal has no sub")

	user = user_name_for_sub(sub, service.key)
	if frappe.db.exists("User", user):
		return user

	first_name, last_name = _names(principal)
	user_doc = frappe.get_doc(
		{
			"doctype": "User",
			# Forces `name` to the sub-derived id; see register_user for why.
			"email": user,
			"first_name": first_name or "IAM User",
			"last_name": last_name or None,
			"send_welcome_email": 0,
			# Frappe's validate_username clears a username another account already holds.
			# The login email and DA-ID are unique too; sync_profile sets them right after
			# the first sign-in, skipping a value another account holds.
			"username": _username(principal),
			"da_registry_id": _claim(principal, "da_id"),
			"enabled": 1,
		}
	)
	try:
		user_doc.insert(ignore_permissions=True)

	except frappe.DuplicateEntryError:
		# Two first requests raced; the other one created it.
		frappe.db.rollback()
	return user


def _names(principal: dict) -> tuple[str, str]:
	"""`(first_name, last_name)` of the person: the provider's `given_name` and `family_name`, else its `name` split at the first space."""
	given = (principal.get("given_name") or "").strip()
	family = (principal.get("family_name") or "").strip()
	if given or family:
		return given, family
	first, _sep, last = (principal.get("name") or "").strip().partition(" ")
	return first, last.strip()


_MOBILE_PATTERN = re.compile(r"^\+?\d{6,15}$")
_BIRTH_DATE_FORMATS = ("%Y-%m-%d", "%Y/%m/%d")


def sync_profile(user: str, principal: dict) -> bool:
	"""Copy the person's details from the provider's claims onto their `User` and `Address`. Returns whether anything changed."""
	current = frappe.db.get_value(
		"User",
		user,
		[
			"first_name",
			"last_name",
			"full_name",
			"mobile_no",
			"birth_date",
			"gender",
			"language",
			"time_zone",
			"oan_login_email",
			DA_REGISTRY_ID_FIELD,
			"username",
		],
		as_dict=True,
	)
	if not current:
		return False

	wanted: dict = {}
	first, last = _names(principal)
	if first or last:
		wanted["first_name"] = first or "IAM User"
		wanted["last_name"] = last or None
		wanted["full_name"] = " ".join(p for p in (first, last) if p)
	mobile = str(principal.get("phone_number") or "").strip().replace(" ", "")
	if _MOBILE_PATTERN.match(mobile):
		wanted["mobile_no"] = mobile
	for fmt in _BIRTH_DATE_FORMATS:
		try:
			birth_date = datetime.strptime(str(principal.get("birthdate")).strip(), fmt).date()
		except ValueError:
			continue
		if birth_date <= date.today():
			wanted["birth_date"] = birth_date
		break
	gender = str(principal.get("gender") or "").strip().title()
	if gender and frappe.db.exists("Gender", gender):
		wanted["gender"] = gender
	# A `locale` claim such as `am` or `en-US`, matched to a Frappe `Language`.
	locale = str(principal.get("locale") or "").strip().replace("_", "-")
	language = next(
		(c for c in (locale, locale.split("-")[0]) if c and frappe.db.exists("Language", c)), None
	)
	if language:
		wanted["language"] = language
	time_zone = str(principal.get("zoneinfo") or "").strip()
	try:
		ZoneInfo(time_zone)
		wanted["time_zone"] = time_zone
	except ValueError, ZoneInfoNotFoundError:
		pass

	# Unique columns: a value another account already holds is skipped rather than
	# failing the sign-in, as for the login email.
	for field, value in (
		(DA_REGISTRY_ID_FIELD, _claim(principal, "da_id")),
		("username", _username(principal)),
	):
		if value and not frappe.db.exists("User", {field: value, "name": ("!=", user)}):
			wanted[field] = value

	changes = {k: v for k, v in wanted.items() if (current.get(k) or None) != (v or None)}
	# The login email column is unique, so a claim another account already holds is skipped
	# rather than failing the sign-in. These accounts have no password, so the address is
	# only an identifier, never a way in.
	changed = False
	email = str(principal.get("email") or "").strip().lower()
	if (
		email
		and "@" in email
		and email != (current.get("oan_login_email") or None)
		and not frappe.db.exists("User", {"oan_login_email": email, "name": ("!=", user)})
	):
		from oan_auth_service.api.v1.auth import set_login_email

		set_login_email(user, email)
		changed = True
	if changes:
		frappe.db.set_value("User", user, changes, update_modified=False)
		changed = True
	# The address and picture are best effort: a claim that cannot be saved never refuses the sign-in.
	changed = _best_effort("address", _sync_address, user, principal.get("address")) or changed
	return _best_effort("picture", sync_user_image, user, principal.get("picture")) or changed


def _claim(principal: dict, key: str) -> str | None:
	"""A string claim, stripped, or None when it is missing or blank."""
	value = str(principal.get(key) or "").strip()
	return value or None


def _username(principal: dict) -> str | None:
	"""The `preferred_username` claim in uppercase: the local `User.username`."""
	value = _claim(principal, "preferred_username")
	return value.upper() if value else None


def _best_effort(what: str, sync, user: str, claim) -> bool:
	frappe.db.savepoint("iam_sync")
	try:
		return sync(user, claim)
	except Exception:
		frappe.db.rollback(save_point="iam_sync")
		frappe.log_error(title=f"oan_auth_service: could not sync {what}", message=frappe.get_traceback())
		return False


def _sync_address(user: str, claim) -> bool:
	"""Keep the person's personal `Address`, linked to the `User`, in line with the `address` claim."""
	if not isinstance(claim, dict):
		return False
	text = lambda key: str(claim.get(key) or "").strip()  # noqa: E731
	country = text("country")
	wanted = {
		"address_line1": text("street_address"),
		"city": text("locality"),
		"state": text("region"),
		"pincode": text("postal_code"),
		"country": country if frappe.db.exists("Country", country) else "",
	}
	wanted = {k: v for k, v in wanted.items() if v}
	if not wanted:
		return False

	existing = frappe.get_all(
		"Address",
		filters=[
			["Dynamic Link", "link_doctype", "=", "User"],
			["Dynamic Link", "link_name", "=", user],
			["Address", "address_type", "=", "Personal"],
		],
		pluck="name",
		order_by="creation asc, name asc",
		limit=1,
	)
	if existing:
		current = frappe.db.get_value("Address", existing[0], list(wanted), as_dict=True)
		changes = {k: v for k, v in wanted.items() if (current.get(k) or "") != v}
		if changes:
			frappe.db.set_value("Address", existing[0], changes)
		return bool(changes)
	if not all(wanted.get(k) for k in ("address_line1", "city", "country")):
		return False
	frappe.get_doc(
		{
			"doctype": "Address",
			"address_type": "Personal",
			**wanted,
			"links": [{"link_doctype": "User", "link_name": user}],
		}
	).insert(ignore_permissions=True)
	return True


def granted_roles(principal: dict, service) -> set[str]:
	"""Frappe roles login option `service` grants `principal`. Callers must treat empty as "no access"."""
	wanted = set(service.default_roles or [])
	if service.application:
		wanted |= set(((principal.get("client_roles") or {}).get(service.application)) or [])
	wanted -= REFUSED_ROLES
	if not wanted:
		return set()
	# One query for all roles, not an `exists` per role on every request.
	return set(frappe.get_all("Role", filters={"name": ("in", list(wanted))}, pluck="name"))


def sync_roles(user: str, principal: dict, service) -> bool:
	"""Set the user's Frappe roles to what `service` grants `principal`.

	Returns whether any role was added or removed.
	"""
	wanted = granted_roles(principal, service)
	held = set(frappe.get_all("Has Role", filters={"parent": user, "parenttype": "User"}, pluck="role"))

	to_add = sorted(wanted - held)
	to_remove = sorted(held - wanted)
	if not (to_add or to_remove):
		return False

	user_doc = frappe.get_doc("User", user)
	user_doc.flags.ignore_permissions = True
	if to_add:
		user_doc.add_roles(*to_add)
	if to_remove:
		user_doc.remove_roles(*to_remove)
	return True


def run_login_hooks(user: str, principal: dict, login_option: str) -> bool:
	"""Call every `oan_auth_on_delegated_login` hook in app install order; returns whether any reported a change."""
	changed = False
	for hook_path in frappe.get_hooks(LOGIN_HOOK):
		try:
			hook = frappe.get_attr(hook_path)
			changed = bool(hook(user=user, principal=principal, login_option=login_option)) or changed
		except LoginDenied:
			raise
		except Exception:
			# Deferred: the refused request is rolled back, and an inserted row with it.
			frappe.log_error(
				title=f"{LOGIN_HOOK} hook failed: {hook_path}",
				message=frappe.get_traceback(),
				defer_insert=True,
			)
			raise
	return changed
