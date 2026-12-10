"""Create the OAN Administrator role and grant it admin permissions on existing sites."""

from oan_auth_service.setup.install import ensure_central_admin_role


def execute():
	ensure_central_admin_role()
