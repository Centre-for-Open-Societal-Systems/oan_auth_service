"""Tests for the oan_auth_on_password_login hook: an app's refusal only once the password is right."""

import json
import unittest
from unittest.mock import patch

import frappe
import frappe.api

from oan_auth_service.api.router import ensure_routes_registered
from oan_auth_service.api.utils import LoginRefused
from oan_auth_service.api.v1.auth import PASSWORD_LOGIN_HOOK, issue_temporary_password
from oan_auth_service.tests.test_router import make_test_request
from oan_auth_service.tests.utils import cleanup_user, clear_rate_limits, configured_keys, make_user

PASSWORD = "Original1!"
REFUSAL_CODE = "ORG_NOT_ACTIVE"
REFUSAL_MESSAGE = "Organisation is not in active status."

# Users the test hook refuses, and every user it was called for.
_refused: set[str] = set()
_calls: list[str] = []


def refuse_listed_users(user: str) -> None:
	_calls.append(user)
	if user in _refused:
		raise LoginRefused(REFUSAL_MESSAGE, REFUSAL_CODE)


def broken_hook(user: str) -> None:
	raise RuntimeError("hook bug")


def _login(usr: str, pwd: str) -> tuple[int, dict]:
	req = make_test_request("/api/v1/auth/login", method="POST", data={"usr": usr, "pwd": pwd})
	res = frappe.api.handle(req)
	return res.status_code, json.loads(res.get_data(as_text=True))


class _PasswordLoginHookCase(unittest.TestCase):
	"""Registers `hook_path` as the only oan_auth_on_password_login hook for each test."""

	hook_path = f"{__name__}.refuse_listed_users"

	def setUp(self):
		ensure_routes_registered()
		self.users = []
		_refused.clear()
		_calls.clear()
		clear_rate_limits()
		self.addCleanup(clear_rate_limits)

		original = frappe.get_hooks

		def get_hooks(hook=None, *args, **kwargs):
			if hook == PASSWORD_LOGIN_HOOK:
				return [self.hook_path]
			return original(hook, *args, **kwargs)

		patcher = patch("frappe.get_hooks", side_effect=get_hooks)
		patcher.start()
		self.addCleanup(patcher.stop)

	def tearDown(self):
		for user in self.users:
			cleanup_user(user)
		frappe.set_user("Administrator")

	def _user(self, enabled: bool = True, refused: bool = False) -> str:
		user = make_user(f"pwhook_{frappe.generate_hash(length=8)}@example.com", PASSWORD)
		self.users.append(user)
		if not enabled:
			frappe.db.set_value("User", user, "enabled", 0)
		if refused:
			_refused.add(user)
		frappe.db.commit()  # nosemgrep: frappe-manual-commit
		frappe.clear_messages()
		return user

	def _assert_refused_by_app(self, status: int, body: dict):
		self.assertEqual(status, 403, msg=body)
		self.assertEqual(body["code"], REFUSAL_CODE)
		self.assertEqual(body["message"], REFUSAL_MESSAGE)
		self.assertNotIn("access_token", json.dumps(body))
		self.assertNotIn("refresh_token", json.dumps(body))


class TestPasswordLoginHook(_PasswordLoginHookCase):
	def test_correct_password_refused_by_hook_returns_the_apps_code(self):
		user = self._user(refused=True)

		with configured_keys():
			status, body = _login(user, PASSWORD)

		self._assert_refused_by_app(status, body)

	def test_wrong_password_never_reaches_the_hook(self):
		"""Otherwise the app's code would tell an anonymous caller which accounts it refuses."""
		enabled = self._user(refused=True)
		disabled = self._user(enabled=False, refused=True)

		with configured_keys():
			answers = [_login(enabled, "Not-the-password-1"), _login(disabled, "Not-the-password-1")]

		for status, body in answers:
			self.assertEqual(status, 401, msg=body)
			self.assertEqual(body["code"], "AUTHENTICATION_ERROR")
		self.assertEqual(_calls, [])

	def test_disabled_account_refused_by_hook_returns_the_apps_code(self):
		"""An app that disabled the account for its own reason names that reason, not USER_NOT_ACTIVE."""
		user = self._user(enabled=False, refused=True)

		with configured_keys():
			status, body = _login(user, PASSWORD)

		self._assert_refused_by_app(status, body)

	def test_disabled_account_not_refused_by_hook_still_returns_user_not_active(self):
		user = self._user(enabled=False)

		with configured_keys():
			status, body = _login(user, PASSWORD)

		self.assertEqual(status, 403, msg=body)
		self.assertEqual(body["code"], "USER_NOT_ACTIVE")
		self.assertEqual(_calls, [user])

	def test_temporary_password_refused_by_hook_returns_the_apps_code(self):
		"""Not PASSWORD_CHANGE_REQUIRED: a new password would not let this user in either."""
		user = self._user(refused=True)
		issue_temporary_password(user, "Temp1234")
		frappe.db.commit()  # nosemgrep: frappe-manual-commit
		frappe.clear_messages()

		with configured_keys():
			status, body = _login(user, "Temp1234")

		self._assert_refused_by_app(status, body)

	def test_hook_that_does_not_refuse_lets_the_user_in(self):
		user = self._user()

		with configured_keys():
			status, body = _login(user, PASSWORD)

		self.assertEqual(status, 200, msg=body)
		self.assertIn("access_token", body["data"])
		self.assertEqual(_calls, [user])


class TestBrokenPasswordLoginHook(_PasswordLoginHookCase):
	hook_path = f"{__name__}.broken_hook"

	def test_crashing_hook_refuses_the_login(self):
		"""A hook that crashes must refuse the login, never skip the check it exists for."""
		user = self._user()

		with configured_keys(), patch("frappe.log_error") as log_error:
			status, body = _login(user, PASSWORD)

		self.assertEqual(status, 500, msg=body)
		self.assertNotIn("access_token", json.dumps(body))
		log_error.assert_called_once()
