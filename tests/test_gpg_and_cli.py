"""Unit tests for GPG status parser and headless CLI subcommands."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from hash_finder.cli import run_cli
from hash_finder.core.gpg import parse_gpg_status, verify_gpg_signature
from hash_finder.core.updater import UpdateApplyResult, UpdateInfo


def test_parse_gpg_status_variants() -> None:
    good = (
        "[GNUPG:] NEWSIG\n"
        "[GNUPG:] GOODSIG 1234ABCD Alice <alice@example.com>\n"
        "[GNUPG:] VALIDSIG DEADBEEF1234 2026-01-01 0 0 0 4 8 00 DEADBEEF1234\n"
    )
    res_good = parse_gpg_status(good, returncode=0)
    assert res_good.valid is True
    assert res_good.status == "GOOD_SIG"
    assert res_good.key_id == "1234ABCD"
    assert "Alice" in res_good.signer
    assert res_good.fingerprint == "DEADBEEF1234"

    bad = "[GNUPG:] BADSIG 1234ABCD Alice <alice@example.com>\n"
    res_bad = parse_gpg_status(bad, returncode=1)
    assert res_bad.valid is False
    assert res_bad.status == "BAD_SIG"

    no_key = "[GNUPG:] ERRSIG 9999EEEE 1 8 00 0 9\n[GNUPG:] NO_PUBKEY 9999EEEE\n"
    res_nokey = parse_gpg_status(no_key, returncode=2)
    assert res_nokey.valid is False
    assert res_nokey.status == "NO_PUBKEY"

    revoked = "[GNUPG:] REVKEYSIG 1234ABCD Alice\n"
    assert parse_gpg_status(revoked, returncode=0).status == "REVOKED_KEY"
    assert parse_gpg_status(revoked, returncode=0).valid is False

    expired = "[GNUPG:] EXPKEYSIG 1234ABCD Alice\n"
    assert parse_gpg_status(expired, returncode=0).status == "EXPIRED_KEY"
    assert parse_gpg_status(expired, returncode=0).valid is False


def test_verify_gpg_signature_when_gpg_missing(tmp_path: Path) -> None:
    sig = tmp_path / "file.asc"
    sig.write_text("dummy", encoding="utf-8")
    with patch("hash_finder.core.gpg.shutil.which", return_value=None):
        res = verify_gpg_signature(sig)
    assert res.valid is False
    assert res.status == "NO_GPG"


def test_cli_subcommands_end_to_end(tmp_path: Path, capsys) -> None:
    sample = tmp_path / "data.bin"
    sample.write_bytes(b"cli-test-payload")
    copy = tmp_path / "copy.bin"
    copy.write_bytes(b"cli-test-payload")
    sha = hashlib.sha256(b"cli-test-payload").hexdigest()

    # 1. hash --json
    assert run_cli(["hash", str(sample), "--algo", "SHA-256", "--json"]) == 0
    out_hash = json.loads(capsys.readouterr().out)
    assert out_hash["digests"]["SHA-256"] == sha

    # 2. search --json
    assert run_cli(["search", str(tmp_path), sha, "--json"]) == 0
    out_search = json.loads(capsys.readouterr().out)
    assert len(out_search["hits"]) == 2

    # 3. duplicates --json
    assert run_cli(["duplicates", str(tmp_path), "--json"]) == 0
    out_dup = json.loads(capsys.readouterr().out)
    assert len(out_dup["groups"]) == 1

    # 4. verify manifest
    manifest = tmp_path / "SHA256SUMS"
    manifest.write_text(f"{sha}  data.bin\n", encoding="utf-8")
    assert run_cli(["verify", str(manifest), str(tmp_path), "--json"]) == 0
    out_ver = json.loads(capsys.readouterr().out)
    assert out_ver[0]["status"] == "MATCH"

    # 5. identify --json
    assert run_cli(["identify", sha, "--json"]) == 0
    out_id = json.loads(capsys.readouterr().out)
    assert any(m["name"] == "SHA-256" for m in out_id)

    # 6. update --check --json & apply (mocked)
    mock_info = UpdateInfo(
        update_available=True,
        current_version="1.4.0",
        latest_version="1.5.0",
        release_url="https://github.com/gokulkrishnar16/linux-hash-finder/releases/tag/v1.5.0",
        assets={"SHA256SUMS.txt": "https://github.com/gokulkrishnar16/linux-hash-finder/releases/download/v1.5.0/SHA256SUMS.txt"},
    )
    with patch("hash_finder.cli.check_for_updates", return_value=mock_info):
        assert run_cli(["update", "--check", "--json"]) == 0
    out_upd_chk = json.loads(capsys.readouterr().out)
    assert out_upd_chk["update_available"] is True
    assert out_upd_chk["latest_version"] == "1.5.0"

    with (
        patch("hash_finder.cli.check_for_updates", return_value=mock_info),
        patch(
            "hash_finder.cli.apply_in_app_update",
            return_value=UpdateApplyResult(True, False, "Updated to v1.5.0."),
        ),
    ):
        assert run_cli(["update", "--json"]) == 0
    out_upd_apply = json.loads(capsys.readouterr().out)
    assert out_upd_apply["success"] is True

    # 7. encode / decode --json
    assert run_cli(["encode", "base64", "--text", "linux", "--json"]) == 0
    out_enc = json.loads(capsys.readouterr().out)
    assert out_enc["output"] == "bGludXg="

    assert run_cli(["decode", "base64", "--text", "bGludXg=", "--json"]) == 0
    out_dec = json.loads(capsys.readouterr().out)
    assert out_dec["output"] == "linux"

    # 8. password generate & check --json
    assert run_cli(["password", "generate", "--length", "18", "--json"]) == 0
    out_pw = json.loads(capsys.readouterr().out)
    assert out_pw["length"] == 18
    assert out_pw["entropy_bits"] > 60

    assert run_cli(["password", "check", "password1234", "--json"]) == 0
    out_chk = json.loads(capsys.readouterr().out)
    assert out_chk["rating"] == "Very Weak"

    # 9. shell-menu status --json
    assert run_cli(["shell-menu", "status", "--json"]) == 0
    out_sm = json.loads(capsys.readouterr().out)
    assert isinstance(out_sm["installed"], bool)
