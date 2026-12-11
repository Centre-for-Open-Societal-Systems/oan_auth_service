"""Add `User.da_registry_id` to sites that already have this app installed.

See docs/ARCHITECTURE.md, Fields added to `User`.
"""

from oan_auth_service.setup.install import create_da_registry_id_field


def execute():
	create_da_registry_id_field()
