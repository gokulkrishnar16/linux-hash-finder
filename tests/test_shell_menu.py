"""Unit tests for cross-platform 1-click file manager context-menu registration."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

from hash_finder.core.shell_menu import (
    install_shell_menu,
    is_shell_menu_installed,
    remove_shell_menu,
)


def test_linux_shell_menu_install_status_and_remove(tmp_path: Path) -> None:
    assert is_shell_menu_installed(platform_override="posix", linux_data_home=tmp_path) is False

    res_add = install_shell_menu(platform_override="posix", linux_data_home=tmp_path)
    assert res_add.installed is True
    assert len(res_add.targets) == 3
    for target in res_add.targets:
        assert Path(target).is_file()

    assert is_shell_menu_installed(platform_override="posix", linux_data_home=tmp_path) is True

    nautilus_script = Path(res_add.targets[0]).read_text(encoding="utf-8")
    assert "hash-finder" in nautilus_script or "hash_finder.main" in nautilus_script

    res_rm = remove_shell_menu(platform_override="posix", linux_data_home=tmp_path)
    assert res_rm.installed is False
    assert is_shell_menu_installed(platform_override="posix", linux_data_home=tmp_path) is False


def test_windows_shell_menu_install_and_remove_mocked_registry() -> None:
    fake_winreg = MagicMock()
    fake_winreg.HKEY_CURRENT_USER = 1
    fake_winreg.REG_SZ = 1
    fake_winreg.CreateKey.return_value.__enter__.return_value = MagicMock()
    fake_winreg.OpenKey.return_value.__enter__.return_value = MagicMock()

    with patch("hash_finder.core.shell_menu.winreg", fake_winreg):
        assert is_shell_menu_installed(platform_override="nt") is True
        res = install_shell_menu(platform_override="nt")
        assert res.installed is True
        assert fake_winreg.SetValueEx.call_count >= 6

        res_rm = remove_shell_menu(platform_override="nt")
        assert res_rm.installed is False
        assert fake_winreg.DeleteKey.call_count == 4
