"""Test a connector without an account, against a stand-in of the provider.

Subclass :class:`FakeProvider` with what is the provider's own (routes and the
shape of its answers); the faults and the record of requests come with it.

    class FakeAcme(FakeProvider):
        accounts = ({"ACME_TOKEN": "fake-token-one"},)
        credential_names = ("ACME_TOKEN",)
        def routes(self, request, account): ...

This package uses the standard library and nothing else of its own.
"""

from servonaut_connector.testing._control import running, serve
from servonaut_connector.testing._fake import FakeProvider, FakeReply, FakeRequest, FakeServer

__all__ = ["FakeProvider", "FakeReply", "FakeRequest", "FakeServer", "running", "serve"]
