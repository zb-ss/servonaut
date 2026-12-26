"""The switches of the pretend marketplace and what each does (no imports)."""

#: The two versions of the connector the pretend registry publishes.
OLD, NEW = "1.0.0", "1.1.0"

#: What the registry serves.
REGISTRY_SWITCHES = {
    "new-version": f"publish {NEW}, which may do more than {OLD}",
    "block": f"block {OLD}",
    "warn": f"put a warning on {OLD}",
    "unblock": "drop blocks and warnings",
    "revoke-key": "remove the signing key and sign with a new one, without the connector",
    "expired": "serve a list that has run out",
    "wrong-signature": "serve a list whose signature does not match",
    "changed-package": "serve a connector package that is not the signed one",
    "offline": "close every connection without an answer",
    "healthy": "serve genuine, current files again (ends expired, wrong-signature, "
               "changed-package and offline)",
}
#: What the stand-in installer does at its package step.
INSTALLER_SWITCHES = {
    "installer-hang": "hang while installing packages, until installer-ok",
    "installer-fail": "fail while installing packages",
    "installer-ok": "install again",
}
