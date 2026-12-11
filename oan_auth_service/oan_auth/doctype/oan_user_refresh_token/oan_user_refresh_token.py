import frappe
from frappe.model.document import Document
from frappe.query_builder import Interval
from frappe.query_builder.functions import Now


class OANUserRefreshToken(Document):
	"""A single issued refresh token, stored as a hash. No role may read or write it."""

	@staticmethod
	def clear_old_logs(days=0):
		"""Delete rows `days` past their expiry. Housekeeping only; `refresh()` re-checks `expires_at`."""
		table = frappe.qb.DocType("OAN User Refresh Token")
		frappe.db.delete(table, filters=(table.expires_at < (Now() - Interval(days=days))))
