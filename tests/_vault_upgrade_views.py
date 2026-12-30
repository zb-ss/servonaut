"""Sample reviews and a fake service for the upgrade screen's tests and pictures."""
from __future__ import annotations

import inspect
from dataclasses import dataclass
from types import SimpleNamespace

from servonaut.services.vault import format_upgrade, upgrade

from tests.test_vault_newer_switch_off import _SwitchedService
from tests.test_vault_workspace_views import _TEAM

VAULT_ID = _TEAM
VAULT = "Platform team"
ME = 1
_PEOPLE = {
    1: ("Alex Doe", "alex@example.com", "owner"),
    2: ("Maria Santos", "maria@example.com", "member"),
    3: ("Lee Tanaka", "lee@example.com", "member"),
    4: ("Noor Haddad", "noor@example.com", "member"),
    5: ("Sam Roe", "sam@example.com", "admin"),
    6: ("Jo Park", "jo@example.com", "member"),
    7: ("Pat Moreno", "pat@example.com", "member"),
    8: ("Chris Okafor", "chris@example.com", "member"),
}
ESCROW = "1674d230-0000-4000-8000-000000000000"  # leak-guard:allow, an invented id


@dataclass(frozen=True)
class _Keys:
    """What the screen reads of a recipient's checked identity."""

    fingerprint: bytes
    keys_fingerprint: bytes


def overview(
    *, recipients=(1, 2, 3, 4), without=(5, 6), awaiting=(7,), unusable=(8,), loses=(5,), devices=("d-1",),
    member_devices=(2,), secrets=3, emergency=1, removed=(("Office safe", ESCROW),), sole=True, differs=True,
    blockers=(), personal=False, items_problem=None, unlisted=(), known_since="", marks=None, people=_PEOPLE,
    version=1,
) -> upgrade.Overview:
    """A review as the service makes it; by default one with something in every section."""
    review = format_upgrade.UpgradeReview(
        vault_id=VAULT_ID, version=version, record_hash=b"r",
        recipients=tuple(
            format_upgrade.Recipient(
                user_id=user_id, role=people[user_id][2],
                identity=_Keys(fingerprint=bytes([user_id % 256]) * 32, keys_fingerprint=bytes([(user_id + 8) % 256]) * 32),
                first_access=user_id == 3, first_sight=user_id == 4)
            for user_id in recipients),
        without_keys=tuple(without), unusable_keys=tuple((user_id, "keys_invalid") for user_id in unusable),
        awaiting_approval=tuple(awaiting), loses_access=tuple(loses), not_grantable=(),
        own_devices_outdated=tuple(devices), members_with_outdated_devices=tuple(member_devices),
        named_secrets=secrets, emergency_keys=emergency,
        removed_recovery_keys=tuple(
            format_upgrade.RemovedRecoveryKey(escrow_id=escrow, label=label) for label, escrow in removed),
        makes_recovery_key=bool(removed), blockers=tuple(blockers),
        warnings=(*(("sole_holder",) if sole else ()), *(("service_differs",) if differs else ())),
        token=format_upgrade._CHECKED,
    )
    return upgrade.Overview(
        review=review, names={user_id: row[0] for user_id, row in people.items()},
        devices={"d-1": "build workstation"}, unlisted=tuple(unlisted), items_problem=items_problem,
        personal=personal, vault_name=VAULT, known_since=known_since, marks=marks or {},
        roles={user_id: row[2] for user_id, row in people.items()},
        in_full={"people": [[user_id, row[0], row[1]] for user_id, row in people.items()]},
    )


def short_overview() -> upgrade.Overview:
    return overview(
        recipients=(1,), without=(), awaiting=(), unusable=(), loses=(), devices=(), member_devices=(),
        secrets=0, emergency=0, removed=(), sole=False, differs=False, personal=True,
        people={1: _PEOPLE[1]})


RESULT = {"recovery_key_owed": True}
MADE = {"escrow_id": "74d2309e-0000-4000-8000-000000000000", "can_open_vault": True, "listed_as_made": True}  # leak-guard:allow, an invented id
PRINTED = "SVTR2-1CR5A-YMZRK-MGWCT-RFPHC-FV0H6-SDR19-EAXWA-3JQM3-N36Z4-5SWC6-35Z68"


class Printed(str):
    short_id = "74d2309e"


class UpgradeService(_SwitchedService):
    """The views service with an upgrade that asks for its yes the way the real one does."""

    def __init__(self, *, reviews=None, result=RESULT, made=MADE) -> None:
        super().__init__(on=True)
        self.store = SimpleNamespace(identity=SimpleNamespace(user_id=ME))
        #: What each read finds, in turn; the last one stays.  An exception is raised.
        self.reviews = list(reviews) if reviews is not None else [overview()]
        self.result, self.made = result, made
        #: Run before the yes is asked, with the question channel; and after it was given.
        self.before_confirm = self.after_yes = None
        self.answers: list[bool] = []
        self.sent: list[str] = []
        #: What the identity read says about upgrades, and the reader's rights and role.
        self.upgrades: object = True
        self.permissions = {"rotate": True}
        self.role = "owner"

    async def status(self):
        status = await super().status()
        status["remote"]["settings"] = {"format2": {"upgrades_enabled": self.upgrades}}
        return status

    async def list_vaults(self):
        rows = await super().list_vaults()
        for row in rows:
            # As the service sends a list: no word about upgrades.
            row["format_upgrade"], row["permissions"], row["my_role"] = None, self.permissions, self.role
        return rows

    def _read(self):
        found = self.reviews.pop(0) if len(self.reviews) > 1 else self.reviews[0]
        if isinstance(found, BaseException):
            raise found
        return found

    async def review_upgrade(self, *, vault_id):
        self.calls.append("review_upgrade")
        return self._read()

    async def upgrade_vault(self, *, vault_id, confirm, ask=None):
        self.calls.append("upgrade_vault")
        if self.before_confirm is not None:
            await self.before_confirm(ask)
        said = confirm(self._read())
        if inspect.isawaitable(said):
            said = await said
        self.answers.append(said)
        if said is not True:
            return None
        if self.after_yes is not None:
            await self.after_yes()
        self.sent.append(vault_id)
        return dict(self.result)

    async def setup_escrow(self, *, vault_id, label, recovery_confirmation, ask=None, terminal=False):
        self.given.append(("setup_escrow", {"label": label, "terminal": terminal}))
        if not await recovery_confirmation(Printed(PRINTED)):
            raise RuntimeError("not kept")
        if isinstance(self.made, BaseException):
            raise self.made
        return dict(self.made)
