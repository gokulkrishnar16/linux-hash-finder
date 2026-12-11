"""Unit tests for local wordlist lookup and trash safety."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from hash_finder.core.trash import move_to_trash
from hash_finder.core.wordlist import _md4_digest, lookup_wordlist


def test_wordlist_lookup_sha256_and_ntlm(tmp_path: Path) -> None:
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("alpha\nbeta\nlinuxpedia\ngamma\n", encoding="utf-8")

    target_sha = hashlib.sha256(b"linuxpedia").hexdigest()
    res = lookup_wordlist(target_sha, wordlist, algorithm="Auto")
    assert res.found is True
    assert res.plaintext == "linuxpedia"
    assert res.algorithm == "SHA-256"
    assert res.attempts == 3

    ntlm_hash = _md4_digest("beta".encode("utf-16le")).hex()
    res_ntlm = lookup_wordlist(ntlm_hash, wordlist, algorithm="NTLM")
    assert res_ntlm.found is True
    assert res_ntlm.plaintext == "beta"

    missing = lookup_wordlist("0" * 64, wordlist, algorithm="SHA-256")
    assert missing.found is False
    assert missing.attempts == 4


def test_move_to_trash_freedesktop_layout(tmp_path: Path, monkeypatch) -> None:
    xdg_data = tmp_path / "xdg_data"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg_data))

    victim = tmp_path / "duplicate.txt"
    victim.write_text("bye", encoding="utf-8")

    trashed = move_to_trash(victim)
    assert not victim.exists()
    assert trashed.exists()
    info_file = xdg_data / "Trash" / "info" / f"{trashed.name}.trashinfo"
    assert info_file.exists()
    assert "DeletionDate=" in info_file.read_text(encoding="utf-8")


def test_move_to_trash_rejects_directories_and_missing_files(tmp_path: Path) -> None:
    folder = tmp_path / "subdir"
    folder.mkdir()
    with pytest.raises(IsADirectoryError):
        move_to_trash(folder)
    with pytest.raises(FileNotFoundError):
        move_to_trash(tmp_path / "does_not_exist.txt")
