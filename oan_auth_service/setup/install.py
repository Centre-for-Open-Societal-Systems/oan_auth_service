"""Schema this app adds to doctypes it does not own, run from both a patch and `after_install`.

See docs/ARCHITECTURE.md, Fields added to `User`.
"""

import frappe
from frappe.database.database import Database

# The canonical name of the field, defined here because this is what creates it.
# Everything that reads it imports from here rather than repeating the string.
LOGIN_EMAIL_FIELD = "oan_login_email"
# The field is Data, so it holds Frappe's varchar length, as does Contact Email.email_id.
# Request schemas cap the email at this, so a longer one is a field error, not a failed
# save. Read from the class: schemas are built at import, before frappe.db is connected.
LOGIN_EMAIL_MAX_LENGTH = Database.VARCHAR_LEN
MUST_CHANGE_PASSWORD_FIELD = "oan_must_change_password"
DA_REGISTRY_ID_FIELD = "da_registry_id"
CENTRAL_ADMIN_ROLE = "OAN Administrator"
CENTRAL_ADMIN_DOCTYPES = ("OAN IAM Service", "Custom DocPerm", "Role", "User", "User Permission")


def after_install():
	create_login_email_field()
	create_must_change_password_field()
	create_da_registry_id_field()
	enable_custom_docperm_tracking()
	index_user_full_name()
	ensure_central_admin_role()


def ensure_central_admin_role():
	"""Create `OAN Administrator` and grant it permissions needed to administer RBAC via `/v1/admin/*`."""
	from frappe.permissions import add_permission, update_permission_property

	if not frappe.db.exists("Role", CENTRAL_ADMIN_ROLE):
		frappe.get_doc(
			{"doctype": "Role", "role_name": CENTRAL_ADMIN_ROLE, "desk_access": 0, "is_custom": 1}
		).insert(ignore_permissions=True)

	for doctype in CENTRAL_ADMIN_DOCTYPES:
		if not frappe.db.exists(
			"Custom DocPerm", {"parent": doctype, "role": CENTRAL_ADMIN_ROLE, "permlevel": 0, "if_owner": 0}
		):
			add_permission(doctype, CENTRAL_ADMIN_ROLE, 0)
		for ptype in ("read", "write", "create", "delete"):
			update_permission_property(doctype, CENTRAL_ADMIN_ROLE, 0, ptype, 1)

	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit


def enable_custom_docperm_tracking():
	"""Turn on `track_changes` for Custom DocPerm, so permission edits leave a Version."""
	from frappe.custom.doctype.property_setter.property_setter import make_property_setter

	if frappe.db.exists(
		"Property Setter",
		{"doc_type": "Custom DocPerm", "doctype_or_field": "DocType", "property": "track_changes"},
	):
		frappe.db.set_value(
			"Property Setter",
			{"doc_type": "Custom DocPerm", "doctype_or_field": "DocType", "property": "track_changes"},
			"value",
			"1",
		)
	else:
		make_property_setter("Custom DocPerm", None, "track_changes", 1, "Check", for_doctype=True)
	frappe.clear_cache(doctype="Custom DocPerm")


def index_user_full_name():
	"""Index `User.full_name`, so the admin user list can prefix-search it without a table scan."""
	from frappe.custom.doctype.property_setter.property_setter import make_property_setter

	make_property_setter("User", "full_name", "search_index", 1, "Check")
	frappe.clear_cache(doctype="User")
	frappe.db.updatedb("User")


def create_login_email_field():
	"""Add `User.oan_login_email`, the real address an account signs in with."""
	from frappe.custom.doctype.custom_field.custom_field import create_custom_field

	create_custom_field(
		"User",
		{
			"fieldname": LOGIN_EMAIL_FIELD,
			"label": "Login Email",
			"fieldtype": "Data",
			"options": "Email",
			# Unique gives a real index, so the resolver's lookup is a single
			# indexed read and two accounts cannot end up on one address. MariaDB
			# permits any number of NULLs under a unique index, so the phone-only
			# accounts that make up most of this platform simply leave it unset.
			"unique": 1,
			"insert_after": "email",
			# Contact data belonging to one person; copying a User would otherwise
			# carry the address onto the duplicate and collide on insert.
			"no_copy": 1,
			"description": (
				"Real address this account signs in with. User.name is a synthetic id "
				"and is never shown to the account holder."
			),
		},
	)

	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit


def create_must_change_password_field():
	"""Add `User.oan_must_change_password`, set while an account holds a temporary password."""
	from frappe.custom.doctype.custom_field.custom_field import create_custom_field

	create_custom_field(
		"User",
		{
			"fieldname": MUST_CHANGE_PASSWORD_FIELD,
			"label": "Must Change Password",
			"fieldtype": "Check",
			"default": "0",
			"insert_after": "send_welcome_email",
			"read_only": 1,
			# A copied User would otherwise inherit the flag along with nothing else
			# about the account's password state.
			"no_copy": 1,
			"description": (
				"Set when an admin issues a temporary password. Cleared once the user sets a password of their own."
			),
		},
	)

	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit


def create_da_registry_id_field():
	"""Add `User.da_registry_id`, the DA-ID the DA Registry issued for this person. Unique."""
	from frappe.custom.doctype.custom_field.custom_field import create_custom_field

	create_custom_field(
		"User",
		{
			"fieldname": DA_REGISTRY_ID_FIELD,
			"fieldtype": "Data",
			"label": "DA Registry ID",
			"insert_after": "username",
			"unique": 1,
			"in_standard_filter": 1,
			"description": (
				"DA-ID issued by the DA Registry. Required for the Development Agent role; "
				"it is the record relationship that limits a DA to their own data."
			),
		},
	)

	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
