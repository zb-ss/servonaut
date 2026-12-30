"""The one translated sentence screens show where the vault can't work."""
from __future__ import annotations

from servonaut.i18n import tr


def vault_unsupported_text() -> str:
    """Matches ``platform_support.VAULT_UNSUPPORTED_MESSAGE``, in the UI's language."""
    return tr("The vault isn't available on Windows yet. Open it with Servonaut on Linux or macOS.")
