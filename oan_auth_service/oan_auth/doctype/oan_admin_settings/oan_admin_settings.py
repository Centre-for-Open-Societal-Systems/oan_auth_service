import frappe
from frappe import _
from frappe.model.document import Document

# Modules of these apps hold doctypes such as User and Role, or this app's own trust configuration.
_PROTECTED_APPS = ("frappe", "oan_auth_service")


class OANAdminSettings(Document):
	"""Which modules, besides the service prefix, make a doctype this service's for the admin API."""

	def validate(self):
		for row in self.allowed_modules:
			app = frappe.db.get_value("Module Def", row.module, "app_name")
			if app in _PROTECTED_APPS:
				frappe.throw(_("Module {0} belongs to {1} and cannot be allowed.").format(row.module, app))
