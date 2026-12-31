"""The hybrid KEM and ML-DSA wrappers, including installations that lack them."""

from __future__ import annotations

import hashlib
import logging
import subprocess
import sys
import textwrap
from collections.abc import Iterator

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat import primitives
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem

from servonaut.services.vault import crypto, hybrid_kem, known_answer


SEED = hashlib.sha256(b"svn-test-vector:hybrid").digest()
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
INFO = b"context"


@pytest.fixture(autouse=True)
def _fresh_usable_check() -> Iterator[None]:
    hybrid_kem._check.cache_clear()
    hybrid_kem._warn_once.cache_clear()
    yield
    hybrid_kem._check.cache_clear()
    hybrid_kem._warn_once.cache_clear()


def test_seed_is_split_with_shake256() -> None:
    expanded = hashlib.shake_256(SEED).digest(112)
    assert hybrid_kem.split_seed(SEED) == (expanded[:64], int.from_bytes(expanded[64:], "big"))


@pytest.mark.parametrize("scalar", [0, ORDER, ORDER + 1])
def test_a_scalar_outside_the_curve_order_gives_no_key(scalar: int) -> None:
    with pytest.raises(crypto.VaultCryptoError):
        hybrid_kem._require_p384_scalar(scalar)


def test_the_scalar_limits_are_the_order_of_p384() -> None:
    hybrid_kem._require_p384_scalar(1)
    hybrid_kem._require_p384_scalar(ORDER - 1)
    assert hybrid_kem._P384_ORDER == ORDER


def test_split_seed_uses_the_scalar_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hybrid_kem, "_P384_ORDER", 1)
    with pytest.raises(crypto.VaultCryptoError, match="P-384"):
        hybrid_kem.split_seed(SEED)


def test_public_key_is_ml_kem_then_the_uncompressed_point() -> None:
    kem_seed, scalar = hybrid_kem.split_seed(SEED)
    kem = mlkem.MLKEM1024PrivateKey.from_seed_bytes(kem_seed).public_key().public_bytes_raw()
    point = ec.derive_private_key(scalar, ec.SECP384R1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    public = hybrid_kem.public_key(SEED)
    assert public == kem + point
    assert len(public) == 1665 and len(kem) == 1568


@pytest.mark.parametrize("length", [1, 32, 69])
def test_seal_and_open_sizes(length: int) -> None:
    sealed = hybrid_kem.seal(b"s" * length, hybrid_kem.public_key(SEED), INFO)
    assert len(sealed) == 1 + 1665 + length + 16
    assert sealed[:1] == b"\x02"
    assert hybrid_kem.open_sealed(sealed, SEED, INFO, length) == b"s" * length


@pytest.mark.parametrize("position", [1, 1600, -1])
def test_damage_to_either_half_or_the_ciphertext_is_refused(position: int) -> None:
    sealed = bytearray(hybrid_kem.seal(b"secret", hybrid_kem.public_key(SEED), INFO))
    sealed[position] ^= 1
    with pytest.raises(crypto.IntegrityError):
        hybrid_kem.open_sealed(bytes(sealed), SEED, INFO, 6)


def test_wrong_seed_info_length_or_prefix_is_refused() -> None:
    sealed = hybrid_kem.seal(b"secret", hybrid_kem.public_key(SEED), INFO)
    for seed, info in ((hashlib.sha256(SEED).digest(), INFO), (SEED, INFO + b"x")):
        with pytest.raises(crypto.IntegrityError):
            hybrid_kem.open_sealed(sealed, seed, info, 6)
    for value, length in ((sealed, 5), (sealed, 7), (b"\x01" + sealed[1:], 6)):
        with pytest.raises(crypto.VaultCryptoError):
            hybrid_kem.open_sealed(value, SEED, INFO, length)
    for seed in (SEED[:-1], SEED + b"\0"):
        with pytest.raises(crypto.VaultCryptoError):
            hybrid_kem.public_key(seed)
        with pytest.raises(crypto.VaultCryptoError):
            hybrid_kem.open_sealed(sealed, seed, INFO, 6)


def test_malformed_public_keys_are_refused() -> None:
    public = hybrid_kem.public_key(SEED)
    bad_point = public[:1568] + b"\x04" + bytes(96)
    hybrid_form = public[:1568] + bytes([0x06 | (public[-1] & 1)]) + public[1569:]
    for value in (public[:-1], public + b"\0", bad_point, hybrid_form, b"\xff" * 1568 + public[1568:]):
        with pytest.raises(crypto.VaultCryptoError):
            hybrid_kem.seal(b"secret", value, INFO)


def test_ml_dsa_signs_and_verifies_with_an_empty_context() -> None:
    public = hybrid_kem.dsa_public_key(SEED)
    signature = hybrid_kem.dsa_sign(SEED, b"message")
    assert (len(public), len(signature)) == (2592, 4627)
    mldsa.MLDSA87PublicKey.from_public_bytes(public).verify(signature, b"message")
    assert hybrid_kem.dsa_verify(public, b"message", signature)
    assert not hybrid_kem.dsa_verify(public, b"messagf", signature)
    assert not hybrid_kem.dsa_verify(public, b"message", signature[:-1])
    assert not hybrid_kem.dsa_verify(public[:-1], b"message", signature)
    other = hybrid_kem.dsa_public_key(hashlib.sha256(SEED).digest())
    assert not hybrid_kem.dsa_verify(other, b"message", signature)


def test_usable_here_and_the_result_is_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    original = hybrid_kem.seal
    monkeypatch.setattr(hybrid_kem, "seal", lambda *args: calls.append(1) or original(*args))
    assert hybrid_kem.is_usable() is True
    assert hybrid_kem.is_usable() is True
    assert calls == [1]


def _refuse(*_args: object, **_kwargs: object) -> None:
    raise UnsupportedAlgorithm("not in this OpenSSL")


@pytest.mark.parametrize(
    "module,class_name", [(mlkem, "MLKEM1024PrivateKey"), (mldsa, "MLDSA87PrivateKey")]
)
def test_an_openssl_without_an_algorithm_is_not_usable(
    monkeypatch: pytest.MonkeyPatch, module: object, class_name: str
) -> None:
    missing = type(class_name, (), {"from_seed_bytes": staticmethod(_refuse)})
    monkeypatch.setattr(module, class_name, missing)
    assert hybrid_kem.is_usable() is False
    with pytest.raises(crypto.VaultCryptoError):
        if module is mlkem:
            hybrid_kem.public_key(SEED)
        else:
            hybrid_kem.dsa_public_key(SEED)


def test_a_library_without_hpke_is_not_usable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.hpke", None)
    monkeypatch.delattr(primitives, "hpke", raising=False)
    assert hybrid_kem.is_usable() is False
    with pytest.raises(crypto.VaultCryptoError):
        hybrid_kem.dsa_verify(bytes(2592), b"message", bytes(4627))


@pytest.mark.parametrize(
    "name", ["public_key", "dsa_public_key", "seal", "open_sealed", "dsa_sign", "dsa_verify"]
)
def test_usable_needs_every_operation_and_never_raises(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    def broken(*_args: object) -> None:
        raise RuntimeError("broken")

    monkeypatch.setattr(hybrid_kem, name, broken)
    assert hybrid_kem.is_usable() is False


@pytest.mark.parametrize("name,result", [("open_sealed", b"other"), ("dsa_verify", False)])
def test_a_wrong_result_is_not_usable(monkeypatch: pytest.MonkeyPatch, name: str, result: object) -> None:
    monkeypatch.setattr(hybrid_kem, name, lambda *_args: result)
    assert hybrid_kem.is_usable() is False


def test_a_library_that_builds_the_suite_differently_is_not_usable(monkeypatch: pytest.MonkeyPatch) -> None:
    library = hybrid_kem._library()
    other = library.hpke.Suite(
        library.hpke.KEM.MLKEM1024_P384, library.hpke.KDF.HKDF_SHA256, library.hpke.AEAD.AES_256_GCM
    )
    monkeypatch.setattr(hybrid_kem, "_library", lambda: library._replace(suite=other))
    # It still agrees with itself; only the value sealed elsewhere shows it.
    sealed = hybrid_kem.seal(b"own", hybrid_kem.public_key(SEED), INFO)
    assert hybrid_kem.open_sealed(sealed, SEED, INFO, 3) == b"own"
    assert hybrid_kem.is_usable() is False


@pytest.mark.parametrize(
    "name,value",
    [
        ("KEM_PUBLIC_KEY_SHA256", "0" * 64),
        ("DSA_PUBLIC_KEY_SHA256", "0" * 64),
        ("SEALED", known_answer.SEALED[:-1] + bytes([known_answer.SEALED[-1] ^ 1])),
        ("PLAINTEXT", b"other"),
    ],
)
def test_every_part_of_the_known_answer_is_compared(
    monkeypatch: pytest.MonkeyPatch, name: str, value: object
) -> None:
    monkeypatch.setattr(known_answer, name, value)
    assert hybrid_kem.is_usable() is False


def test_a_seal_that_opens_to_something_else_is_not_usable(monkeypatch: pytest.MonkeyPatch) -> None:
    # The stored value still opens; only the library's own round trip is wrong.
    original = hybrid_kem.seal
    monkeypatch.setattr(hybrid_kem, "seal", lambda _plaintext, key, info: original(b"other", key, info))
    assert hybrid_kem.is_usable() is False


def test_a_passing_failure_is_asked_again(monkeypatch: pytest.MonkeyPatch) -> None:
    original = hybrid_kem.seal
    calls: list[int] = []

    def fails_once(*args: object) -> bytes:
        calls.append(1)
        if len(calls) == 1:
            raise MemoryError("temporary")
        return original(*args)

    monkeypatch.setattr(hybrid_kem, "seal", fails_once)
    assert [hybrid_kem.is_usable() for _ in range(3)] == [False, True, True]
    assert len(calls) == 2


def test_a_definite_answer_is_kept_and_only_its_type_is_logged(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    calls: list[int] = []

    def differs(*_args: object) -> bytes:
        calls.append(1)
        raise crypto.IntegrityError("canary-text")

    monkeypatch.setattr(hybrid_kem, "open_sealed", differs)
    with caplog.at_level(logging.WARNING, logger=hybrid_kem.__name__):
        assert [hybrid_kem.is_usable() for _ in range(3)] == [False, False, False]
    assert len(calls) == 1
    assert [record.levelno for record in caplog.records] == [logging.WARNING]
    assert "IntegrityError" in caplog.text and "canary-text" not in caplog.text


def test_a_passing_failure_is_logged_once(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(*_args: object) -> None:
        raise OSError("canary-text")

    monkeypatch.setattr(hybrid_kem, "public_key", broken)
    with caplog.at_level(logging.WARNING, logger=hybrid_kem.__name__):
        assert [hybrid_kem.is_usable() for _ in range(3)] == [False, False, False]
    assert len(caplog.records) == 1
    assert "OSError" in caplog.text and "canary-text" not in caplog.text


def test_a_refused_suite_means_the_format_cannot_be_used(monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptography.hazmat.primitives import hpke

    monkeypatch.setattr(hpke, "Suite", _refuse)
    for call in (
        lambda: hybrid_kem.public_key(SEED),
        lambda: hybrid_kem.dsa_verify(bytes(2592), b"message", bytes(4627)),
    ):
        with pytest.raises(crypto.VaultCryptoError, match="cannot use"):
            call()
    assert hybrid_kem.is_usable() is False


def test_a_seal_made_twice_has_another_encapsulation() -> None:
    public = hybrid_kem.public_key(SEED)
    first, second = (hybrid_kem.seal(b"same", public, INFO) for _ in range(2))
    assert first[1:1666] != second[1:1666]


@pytest.mark.parametrize("length", [31, 33])
def test_an_ml_dsa_seed_of_another_length_is_refused(length: int) -> None:
    with pytest.raises(crypto.VaultCryptoError):
        hybrid_kem.dsa_public_key(bytes(length))
    with pytest.raises(crypto.VaultCryptoError):
        hybrid_kem.dsa_sign(bytes(length), b"message")


@pytest.mark.parametrize("value", [None, "text", 32, [0] * 32, memoryview(bytes(32))])
def test_anything_but_bytes_is_a_vault_error(value: object) -> None:
    public = hybrid_kem.public_key(SEED)
    sealed = hybrid_kem.seal(b"x", public, INFO)
    for call in (
        lambda: hybrid_kem.public_key(value),
        lambda: hybrid_kem.seal(value, public, INFO),
        lambda: hybrid_kem.seal(b"x", value, INFO),
        lambda: hybrid_kem.seal(b"x", public, value),
        lambda: hybrid_kem.open_sealed(value, SEED, INFO, 1),
        lambda: hybrid_kem.open_sealed(sealed, value, INFO, 1),
        lambda: hybrid_kem.open_sealed(sealed, SEED, value, 1),
        lambda: hybrid_kem.dsa_public_key(value),
        lambda: hybrid_kem.dsa_sign(value, b"message"),
        lambda: hybrid_kem.dsa_sign(SEED, value),
        lambda: hybrid_kem.dsa_verify(value, b"message", bytes(4627)),
        lambda: hybrid_kem.dsa_verify(bytes(2592), value, bytes(4627)),
        lambda: hybrid_kem.dsa_verify(bytes(2592), b"message", value),
    ):
        with pytest.raises(crypto.VaultCryptoError):
            call()


@pytest.mark.parametrize("length", [-1, "1", None])
def test_the_expected_length_is_a_whole_number(length: object) -> None:
    sealed = hybrid_kem.seal(b"x", hybrid_kem.public_key(SEED), INFO)
    with pytest.raises(crypto.VaultCryptoError):
        hybrid_kem.open_sealed(sealed, SEED, INFO, length)


def test_empty_context_is_refused() -> None:
    public = hybrid_kem.public_key(SEED)
    sealed = hybrid_kem.seal(b"x", public, INFO)
    with pytest.raises(crypto.VaultCryptoError, match="empty"):
        hybrid_kem.seal(b"x", public, b"")
    with pytest.raises(crypto.VaultCryptoError, match="empty"):
        hybrid_kem.open_sealed(sealed, SEED, b"", 1)


def test_the_modules_import_with_an_older_library() -> None:
    script = textwrap.dedent(
        """
        import builtins
        primitives = "cryptography.hazmat.primitives."
        missing = {primitives + name for name in ("hpke", "asymmetric.mlkem", "asymmetric.mldsa")}
        real = builtins.__import__

        def older(name, globals=None, locals=None, fromlist=(), level=0):
            # Missing for Servonaut only: a newer library needs some of them itself.
            asked = {name, *(f"{name}.{part}" for part in fromlist or ())}
            if (globals or {}).get("__name__", "").startswith("servonaut") and asked & missing:
                raise ImportError("not in this release")
            return real(name, globals, locals, fromlist, level)

        builtins.__import__ = older
        from servonaut.services.vault import crypto_v2, hybrid_kem
        assert hybrid_kem.is_usable() is False
        print("imported")
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "imported"
