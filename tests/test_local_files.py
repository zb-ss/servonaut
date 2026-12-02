import os

import pytest

from servonaut.services import local_files as lf


def test_list_folder_order_and_keys(tmp_path):
    (tmp_path / "b.txt").write_text("hello")
    (tmp_path / "A.txt").write_text("")
    (tmp_path / "zdir").mkdir()
    (tmp_path / "Adir").mkdir()
    os.symlink(tmp_path / "b.txt", tmp_path / "link")
    entries = lf.list_folder(str(tmp_path))
    assert [e["name"] for e in entries] == ["Adir", "zdir", "A.txt", "b.txt", "link"]
    b = next(e for e in entries if e["name"] == "b.txt")
    assert b["type"] == "file" and b["size"] == "5" and b["size_bytes"] == 5
    assert b["permissions"] == "" and b["symlink"] is False
    assert b["path"] == str(tmp_path / "b.txt") and b["modified"] and b["mtime"] > 0
    assert next(e for e in entries if e["name"] == "link")["symlink"] is True
    assert entries[0]["type"] == "directory"


def test_list_missing_raises(tmp_path):
    with pytest.raises(lf.LocalOpError):
        lf.list_folder(str(tmp_path / "nope"))


def test_make_folder_and_rename(tmp_path):
    lf.make_folder(str(tmp_path / "new dir"))
    assert (tmp_path / "new dir").is_dir()
    with pytest.raises(lf.LocalOpError):
        lf.make_folder(str(tmp_path / "new dir"))
    (tmp_path / "a").write_text("a")
    (tmp_path / "b").write_text("b")
    with pytest.raises(lf.LocalOpError):
        lf.rename(str(tmp_path / "a"), str(tmp_path / "b"))
    lf.rename(str(tmp_path / "a"), str(tmp_path / "c"))
    assert (tmp_path / "c").exists() and not (tmp_path / "a").exists()
    with pytest.raises(ValueError):
        lf.rename(str(tmp_path / "c"), str(tmp_path / ".."))


def test_delete(tmp_path):
    (tmp_path / "d" / "sub").mkdir(parents=True)
    (tmp_path / "d" / "sub" / "f").write_text("x")
    (tmp_path / "f").write_text("x")
    os.symlink(tmp_path / "d", tmp_path / "lnk")
    (tmp_path / "keep").write_text("x")
    lf.delete([str(tmp_path / "d" / "sub"), str(tmp_path / "f"), str(tmp_path / "lnk")])
    assert sorted(os.listdir(tmp_path)) == ["d", "keep"]
    lf.delete([str(tmp_path / "gone")])  # already gone is fine


def test_delete_refusals(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    for bad in ["", "/", ".", "..", "rel/x", str(tmp_path / "x" / ".."), str(tmp_path / "home"),
                str(tmp_path / "home") + "/", str(tmp_path), "/a\0b"]:
        with pytest.raises(ValueError):
            lf.delete([bad])
    with pytest.raises(ValueError):
        lf.delete([])
    assert (tmp_path / "home").is_dir()


def test_stat_summary_size(tmp_path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "a").write_text("12")
    (tmp_path / "d" / "b").write_text("345")
    (tmp_path / "f").write_text("1234")
    found = lf.stat_many([str(tmp_path / "f"), str(tmp_path / "d"), str(tmp_path / "x")])
    assert set(found) == {str(tmp_path / "f"), str(tmp_path / "d")}
    assert found[str(tmp_path / "f")][0] == 4 and found[str(tmp_path / "d")][2] is True
    assert lf.summarise(str(tmp_path / "d")) == (2, 5)
    assert lf.summarise(str(tmp_path / "f")) == (1, 4)
    assert lf.current_size(str(tmp_path / "d"), True) == 5
    assert lf.current_size(str(tmp_path / "f"), False) == 4
    assert lf.current_size(str(tmp_path / "x"), False) is None


def test_local_places(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "Downloads").mkdir()
    places = lf.local_places()
    assert places[0] == ("Home", str(tmp_path))
    assert ("Downloads", str(tmp_path / "Downloads")) in places
    assert all(label != "Desktop" for label, _ in places)
    assert places[-1][1] == os.sep


def _pretend_case_insensitive(monkeypatch, folder):
    """Make 'A.txt' look like an existing alias of 'a.txt' (as on macOS or Windows)."""
    real_lexists, real_samefile = os.path.lexists, os.path.samefile
    alias = str(folder / "A.txt")

    monkeypatch.setattr(
        lf.os.path, "lexists", lambda p: True if p == alias else real_lexists(p),
    )
    monkeypatch.setattr(
        lf.os.path, "samefile",
        lambda a, b: True if {a, b} == {alias, str(folder / "a.txt")} else real_samefile(a, b),
    )


def test_case_only_rename_works_where_the_target_is_an_alias(tmp_path, monkeypatch):
    (tmp_path / "a.txt").write_text("x")
    _pretend_case_insensitive(monkeypatch, tmp_path)
    lf.rename(str(tmp_path / "a.txt"), str(tmp_path / "A.txt"))
    assert os.listdir(tmp_path) == ["A.txt"]
    assert (tmp_path / "A.txt").read_text() == "x"


def test_rename_onto_a_different_existing_file_is_still_refused(tmp_path):
    (tmp_path / "a.txt").write_text("1")
    (tmp_path / "b.txt").write_text("2")
    with pytest.raises(lf.LocalOpError, match="already exists"):
        lf.rename(str(tmp_path / "a.txt"), str(tmp_path / "b.txt"))
