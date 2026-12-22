from __future__ import annotations

from collections.abc import Iterator

import pytest

from servonaut.i18n import install_language


@pytest.fixture(autouse=True)
def english_afterwards(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.delenv("SERVONAUT_LANGUAGE", raising=False)
    install_language("en")
    yield
    install_language("en")
