"""Tests for signing in to a disabled account: USER_NOT_ACTIVE only once the password is right."""

import json
import unittest

import frappe
import frappe.api

from oan_auth_service.api.router import ensure_routes_registered
from oan_auth_service.api.v1.auth import issue_temporary_password
from oan_auth_service.tests.test_router import make_test_request
from oan_auth_service.tests.utils import cleanup_user, clear_rate_limits, configured_keys, make_user

PASSWORD = "Original1!"


def _login(usr: str, pwd: str) -> tuple[int, dict]:
	req = make_test_request("/api/v1/auth/login", method="POST", data={"usr": usr, "pwd": pwd})
	res = frappe.api.handle(req)
	return res.status_code, json.loads(res.get_data(as_text=True))


class TestInactiveUserLogin(unittest.TestCase):
	def setUp(self):
		ensure_routes_registered()
		self.users = []
		# The endpoint is rate limited per caller address; start each test with a clean budget.
		clear_rate_limits()
		self.addCleanup(clear_rate_limits)

	def tearDown(self):
		for user in self.users:
			cleanup_user(user)
		frappe.set_user("Administrator")

	def _user(self, enabled: bool = True) -> str:
		user = make_user(f"inactive_{frappe.generate_hash(length=8)}@example.com", PASSWORD)
		self.users.append(user)
		if not enabled:
			frappe.db.set_value("User", user, "enabled", 0)
		frappe.db.commit()  # nosemgrep: frappe-manual-commit
		# Creating a user leaves notices ("no roles", "no Email Account") in the message log,
		# which the error envelope would join into the next response's message.
		frappe.clear_messages()
		return user

	def test_correct_password_on_disabled_account_returns_user_not_active(self):
		user = self._user(enabled=False)

		with configured_keys():
			status, body = _login(user, PASSWORD)

		self.assertEqual(status, 403, msg=body)
		self.assertEqual(body["code"], "USER_NOT_ACTIVE")
		self.assertEqual(body["message"], "User is not in active status.")
		self.assertNotIn("access_token", json.dumps(body))
		self.assertNotIn("refresh_token", json.dumps(body))

	def test_wrong_password_and_unknown_account_answer_the_same_plain_401(self):
		"""A disabled account must not answer a wrong password differently, or login becomes an oracle."""
		disabled = self._user(enabled=False)
		enabled = self._user()

		with configured_keys():
			answers = {
				"disabled, wrong password": _login(disabled, "Not-the-password-1"),
				"enabled, wrong password": _login(enabled, "Not-the-password-1"),
				"unknown account": _login("nobody_a2c572@example.com", PASSWORD),
			}

		for label, (status, body) in answers.items():
			self.assertEqual(status, 401, msg=(label, body))
			self.assertEqual(body["code"], "AUTHENTICATION_ERROR", msg=label)
		# Whether an account is enabled must not change the answer to a wrong password.
		self.assertEqual(
			answers["disabled, wrong password"][1]["message"],
			answers["enabled, wrong password"][1]["message"],
		)

	def test_disabled_account_with_temporary_password_returns_user_not_active(self):
		"""Not PASSWORD_CHANGE_REQUIRED: setting a new password would not let this user in."""
		user = self._user()
		issue_temporary_password(user, "Temp1234")
		frappe.db.set_value("User", user, "enabled", 0)
		frappe.db.commit()  # nosemgrep: frappe-manual-commit
		frappe.clear_messages()

		with configured_keys():
			status, body = _login(user, "Temp1234")

		self.assertEqual(status, 403, msg=body)
		self.assertEqual(body["code"], "USER_NOT_ACTIVE")

	def test_re_enabled_account_signs_in_normally(self):
		user = self._user(enabled=False)
		frappe.db.set_value("User", user, "enabled", 1)
		frappe.db.commit()  # nosemgrep: frappe-manual-commit

		with configured_keys():
			status, body = _login(user, PASSWORD)

		self.assertEqual(status, 200, msg=body)
		self.assertIn("access_token", body["data"])
