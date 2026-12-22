"""0.4.0, Sol review r4 of the plugin release: a gh repository argument is read the way gh reads it (go-gh
repository.Parse / git.ParseURL), and the owner is cut only when that argument goes to github.com; gh's configuration
folder is found in go-gh's order."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from egress_guard import scan  # noqa: E402
from egress_guard.scan import forge_cut, gh_config_dir, gh_repo_target, implied_hosts  # noqa: E402


@pytest.fixture
def plain_gh(monkeypatch):
    monkeypatch.delenv("GH_HOST", raising=False)
    monkeypatch.delenv("GH_REPO", raising=False)
    monkeypatch.setattr(scan, "_remote_hosts", lambda cwd: [])
    monkeypatch.setattr(scan, "_gh_logged_in", lambda: [])


@pytest.mark.parametrize(("word", "host"), [
    ("FirstLast/x", ""),
    ("github.com/FirstLast/x", "github.com"),
    ("https://github.com/FirstLast/x", "github.com"),
    ("https://www.github.com/FirstLast/x.git", "github.com"),
    ("https://ghe/FirstLast/x", "ghe"),                       # single-label Enterprise host
    ("https://ghe.example:8443/FirstLast/x", "ghe.example"),  # port
    ("https://10.0.0.5/FirstLast/x", "10.0.0.5"),
    ("git@ghe.example:FirstLast/x.git", "ghe.example"),       # scp-like
    ("ssh://git@ghe.example:2222/FirstLast/x", "ghe.example"),
    ("git+ssh://git@ghe.example/FirstLast/x", "ghe.example"),
    ("git+https://ghe.example/FirstLast/x", "ghe.example"),
    ("ghe/FirstLast/x", "ghe"),                               # HOST/OWNER/REPO without a dot
    ("ghe.example:8443/FirstLast/x", "ghe.example"),
    ("https://ghe.example/FirstLast/x/tree/main", None),      # gh refuses: not exactly OWNER/REPO
    ("FirstLast", None),
    ("a//b", None),
    ("a/b/c/d", None),
])
def test_repo_target_reads_like_gh(word, host):
    assert gh_repo_target(word) == host


@pytest.mark.parametrize("cmd", [
    "gh repo view https://ghe/FirstLast/widget",
    "gh repo view https://ghe.example:8443/FirstLast/widget",
    "gh repo view git@ghe.example:FirstLast/widget.git",
    "gh repo view ssh://git@ghe.example/FirstLast/widget",
    "gh repo view ghe/FirstLast/widget",
    "gh repo clone https://10.0.0.5/FirstLast/widget",
    "gh issue list -R https://ghe/FirstLast/widget",
    "gh issue list -R git@ghe.example:FirstLast/widget",
    "gh issue list --repo=ghe/FirstLast/widget",
    "gh issue list -Rghe/FirstLast/widget",
    "gh issue list -R https://ghe.example/FirstLast/widget/extra",  # unreadable to gh: destination unknown
])
def test_enterprise_owner_is_kept(plain_gh, cmd):
    assert "FirstLast" in forge_cut(cmd)


@pytest.mark.parametrize(("cmd", "host"), [
    ("gh repo view https://ghe/acme/widget", "ghe"),
    ("gh repo view git@ghe.example:acme/widget.git", "ghe.example"),
    ("gh repo view ssh://git@ghe.example:2222/acme/widget", "ghe.example"),
    ("gh issue list -R https://ghe/acme/widget", "ghe"),
    ("gh issue list -R ghe.example:8443/acme/widget", "ghe.example"),
])
def test_enterprise_host_is_the_destination(plain_gh, cmd, host):
    assert implied_hosts(cmd) == [host]


@pytest.mark.parametrize("cmd", [
    "gh repo view FirstLast/widget",
    "gh repo view https://github.com/FirstLast/widget",
    "gh issue list -R FirstLast/widget",
    "gh issue list -R github.com/FirstLast/widget",
])
def test_github_com_owner_is_still_cut(plain_gh, cmd):
    assert "FirstLast" not in forge_cut(cmd)
    assert implied_hosts(cmd) == ["github.com"]


def test_scp_form_on_github_com_keeps_the_owner(plain_gh):
    # the owner regex does not read scp-like words: kept, so at worst a question too many, never a leak
    assert implied_hosts("gh repo view git@github.com:FirstLast/widget.git") == ["github.com"]
    assert "FirstLast" in forge_cut("gh repo view git@github.com:FirstLast/widget.git")


def test_config_dir_order(monkeypatch, tmp_path):
    monkeypatch.setenv("GH_CONFIG_DIR", str(tmp_path / "a"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "x"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "w"))
    assert gh_config_dir() == str(tmp_path / "a")
    monkeypatch.delenv("GH_CONFIG_DIR")
    assert gh_config_dir() == str(tmp_path / "x" / "gh")  # XDG_CONFIG_HOME beats AppData, also on Windows
    monkeypatch.delenv("XDG_CONFIG_HOME")
    monkeypatch.setattr(scan.os, "name", "nt")
    assert gh_config_dir() == str(tmp_path / "w" / "GitHub CLI")
    monkeypatch.setattr(scan.os, "name", "posix")
    assert gh_config_dir() == scan.os.path.join(scan.os.path.expanduser("~"), ".config", "gh")


def test_logins_come_from_that_one_folder(monkeypatch, tmp_path):
    xdg, app = tmp_path / "x" / "gh", tmp_path / "w" / "GitHub CLI"
    xdg.mkdir(parents=True)
    app.mkdir(parents=True)
    (xdg / "hosts.yml").write_text("ghe.example:\n    user: someone\n", encoding="utf-8")
    (app / "hosts.yml").write_text("github.com:\n    user: someone\n", encoding="utf-8")
    monkeypatch.delenv("GH_CONFIG_DIR", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "x"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "w"))
    monkeypatch.setattr(scan, "_GH_LOGINS", [])
    assert scan._gh_logged_in() == ["ghe.example"]
    monkeypatch.delenv("GH_HOST", raising=False)
    monkeypatch.delenv("GH_REPO", raising=False)
    monkeypatch.setattr(scan, "_remote_hosts", lambda cwd: [])
    assert "FirstLast" in forge_cut("gh repo view FirstLast/widget")  # gh talks to ghe.example here


# Sol review r5 ---------------------------------------------------------------------------------------------------

def _hosts_file(monkeypatch, tmp_path, text):
    (tmp_path / "hosts.yml").write_text(text, encoding="utf-8")
    monkeypatch.setenv("GH_CONFIG_DIR", str(tmp_path))
    monkeypatch.delenv("GH_HOST", raising=False)
    monkeypatch.delenv("GH_REPO", raising=False)
    monkeypatch.setattr(scan, "_remote_hosts", lambda cwd: [])
    monkeypatch.setattr(scan, "_GH_LOGINS", [])


@pytest.mark.parametrize("text", [
    "intranet.example: # work\n    user: someone\n",
    "intranet.example:    # work\n    user: someone\n",
    '"intranet.example":\n    user: someone\n',
    "# gh hosts\n---\nintranet.example:\n    oauth_token: x\n    git_protocol: https\n",
])
def test_commented_or_quoted_enterprise_host_is_read(monkeypatch, tmp_path, text):
    _hosts_file(monkeypatch, tmp_path, text)
    assert scan._gh_logged_in() == ["intranet.example"]
    assert not scan.gh_hosts_unsure()
    assert implied_hosts("gh issue list") == ["intranet.example"]
    assert "FirstLast" in forge_cut("gh repo view FirstLast/widget")


@pytest.mark.parametrize("text", [
    "{intranet.example: {user: someone}}\n",
    "intranet.example: {user: someone}\n",
    "? intranet.example\n: {user: someone}\n",
    "  intranet.example:\n      user: someone\n",          # indented root mapping (Sol review r6)
    "# c\n\n  intranet.example:\n      user: someone\n",
    "github.com:\n    user: a\n---\nintranet.example:\n    user: b\n",   # second document
    "%YAML 1.2\n---\nintranet.example:\n    user: b\n",               # directive
    "intranet.example:\n\tuser: b\n",                                  # tab indentation
    "intranet.example:8443:\n    user: b\n",                            # plain key with a colon
])
def test_unreadable_hosts_file_keeps_the_owner(monkeypatch, tmp_path, text):
    _hosts_file(monkeypatch, tmp_path, text)
    assert scan.gh_hosts_unsure()
    assert "FirstLast" in forge_cut("gh repo view FirstLast/widget")


def test_plain_github_hosts_file_still_cuts(monkeypatch, tmp_path):
    _hosts_file(monkeypatch, tmp_path, "github.com: # personal\n    user: someone\n    git_protocol: ssh\n")
    assert scan._gh_logged_in() == ["github.com"]
    assert "FirstLast" not in forge_cut("gh repo view FirstLast/widget")


def test_bom_and_single_document_marker_are_read(monkeypatch, tmp_path):
    _hosts_file(monkeypatch, tmp_path, "\ufeff---\nintranet.example:\n    user: someone\n")
    assert scan._gh_logged_in() == ["intranet.example"]
    assert not scan.gh_hosts_unsure()
