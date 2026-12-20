"""
test_installer_service.py — installer bash-script generation.

Regression guard for the T1543.002 detection gap: the install script's
embedded auditd ruleset (/etc/audit/rules.d/ovs-siem.rules) runs
unconditionally on every install/reinstall (unlike the separate, opt-in
Go-level EnsureAuditd() mechanism), so it must include the systemd unit
directory watches or linux_t1543_002_systemd_service_persistence can never
receive the file-write event it needs.
"""
from app.services.installer_service import generate_install_script


def test_script_watches_systemd_unit_directories_for_t1543():
    script = generate_install_script(server="http://siem.example.com", port=8000)
    for path in ("/etc/systemd/system/", "/usr/lib/systemd/system/", "/lib/systemd/system/"):
        assert f"-w {path} -p wa -k T1543" in script, (
            f"Missing auditd watch rule for {path} — T1543.002 file-write "
            f"detection will stay silent on any newly (re)installed agent."
        )


def test_script_still_watches_execve_for_t1059():
    """Regression guard: adding the T1543 watches must not remove the
    existing execve monitoring the T1059 rules depend on."""
    script = generate_install_script(server="http://siem.example.com", port=8000)
    assert "-a exit,always -F arch=b64 -S execve -k T1059" in script
    assert "-a exit,always -F arch=b32 -S execve -k T1059" in script


def test_script_embeds_server_url():
    script = generate_install_script(server="http://siem.example.com", port=8000)
    assert "http://siem.example.com:8000" in script


# ---------------------------------------------------------------------------
# Install profiles: "netsec" is for game/network nodes (no auditd, netsec feed
# + metrics only). The script is executed for real against a sandbox root with
# stubbed system commands, so these tests check behaviour, not just text.
# ---------------------------------------------------------------------------
import os
import shutil
import subprocess

import pytest

from app.services.installer_service import (
    get_install_command,
    get_reinstall_command,
    normalize_profile,
)

_CMD_KW = dict(
    server="https://siem.example.com", port=443, token="tok", name="sg2",
    enable_logs=True, enable_fim=False, enable_metrics=True,
)


def test_standard_command_is_unchanged():
    cmd = get_install_command(**_CMD_KW)
    assert "--profile" not in cmd


def test_netsec_command_adds_profile_flag():
    assert get_install_command(**_CMD_KW, profile="netsec").endswith(" --profile netsec")
    assert get_reinstall_command(**_CMD_KW, profile="netsec").endswith(" --profile netsec")


@pytest.mark.parametrize("raw,expected", [
    ("netsec", "netsec"), ("NETSEC ", "netsec"), ("standard", "standard"),
    ("", "standard"), (None, "standard"), ("rm -rf /", "standard"),
])
def test_normalize_profile(raw, expected):
    assert normalize_profile(raw) == expected


_STUBS = {
    "curl": """#!/bin/bash
echo "curl $*" >> "$STUB_LOG"
out=""
while [[ $# -gt 0 ]]; do
  case "$1" in -o) out="$2"; shift 2 ;; *) shift ;; esac
done
if [[ -n "$out" ]]; then echo '#!/bin/sh' > "$out"; exit 0; fi
echo '{"agent_key":"key-123"}'
""",
    "hostname": """#!/bin/bash
if [[ "$1" == "-I" ]]; then echo "10.0.0.2 172.17.0.1"; else echo "sg2"; fi
""",
}
for _name in ("systemctl", "augenrules", "apt-get", "yum", "service", "sleep", "auditctl"):
    _STUBS[_name] = f'#!/bin/bash\necho "{_name} $*" >> "$STUB_LOG"\nexit 0\n'


def _run_installer(tmp_path, *flags, pre_existing_rules=False):
    if shutil.which("bash") is None:
        pytest.skip("bash not available")
    root = tmp_path / "root"
    stubs = tmp_path / "stubs"
    for d in (root / "bin", root / "etc", stubs):
        d.mkdir(parents=True)
    for name, body in _STUBS.items():
        f = stubs / name
        f.write_text(body)
        f.chmod(0o755)
    if pre_existing_rules:
        (root / "etc/audit/rules.d").mkdir(parents=True)
        (root / "etc/audit/rules.d/ovs-siem.rules").write_text("-D\n")

    script = generate_install_script(server="https://siem.example.com", port=443)
    script = (
        script.replace("[[ $EUID -ne 0 ]]", "false")
        .replace("/usr/local/bin/ovs-agent", f"{root}/bin/ovs-agent")
        .replace("/etc/systemd/system/ovs-agent.service", f"{root}/bin/ovs-agent.service")
        .replace("/etc/ovs-agent", f"{root}/etc/ovs-agent")
        .replace("/etc/audit/", f"{root}/etc/audit/")
    )
    log = tmp_path / "calls.log"
    log.touch()
    env = dict(os.environ, PATH=f"{stubs}:{os.environ['PATH']}", STUB_LOG=str(log))
    proc = subprocess.run(
        ["bash", "-s", "--", "--token", "tok", "--server", "https://siem.example.com",
         "--name", "sg2", "--logs", "true", "--fim", "true", "--metrics", "true", *flags],
        input=script, text=True, capture_output=True, env=env, timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    config = (root / "etc/ovs-agent/config.yaml").read_text()
    return config, log.read_text(), root


def test_netsec_profile_skips_auditd_and_host_logs(tmp_path):
    config, calls, root = _run_installer(tmp_path, "--profile", "netsec")
    assert 'auth: ""' in config
    assert 'syslog: ""' in config
    assert 'auditd: ""' in config
    assert 'netsec: "/var/log/ovs/netsec.jsonl"' in config
    assert "enable_logs: true" in config      # netsec is read by the tailer
    assert "enable_fim: false" in config      # forced off even with --fim true
    assert "enable_metrics: true" in config
    assert 'agent_key: "key-123"' in config
    assert not (root / "etc/audit/rules.d/ovs-siem.rules").exists()
    for forbidden in ("apt-get", "yum", "augenrules", "auditd"):
        assert forbidden not in calls, calls


def test_netsec_profile_removes_rules_from_earlier_standard_install(tmp_path):
    _, calls, root = _run_installer(tmp_path, "--profile", "netsec", pre_existing_rules=True)
    assert not (root / "etc/audit/rules.d/ovs-siem.rules").exists()
    assert "augenrules --load" in calls


def test_standard_profile_still_configures_auditd(tmp_path):
    config, calls, root = _run_installer(tmp_path)
    assert 'auth: "/var/log/' in config
    assert 'auditd: "/var/log/audit/audit.log"' in config
    assert 'netsec: "/var/log/ovs/netsec.jsonl"' in config
    rules = (root / "etc/audit/rules.d/ovs-siem.rules").read_text()
    assert "-S execve -k T1059" in rules
    assert "augenrules --load" in calls


def test_unknown_profile_is_rejected(tmp_path):
    with pytest.raises(AssertionError, match="--profile must be"):
        _run_installer(tmp_path, "--profile", "bogus")


def test_install_commands_fail_loudly():
    """`curl -s` hid HTTP/TLS errors, so a wrong URL piped nothing into bash
    and the install printed nothing at all."""
    assert get_install_command(**_CMD_KW).startswith("curl -fsSL ")
    assert get_reinstall_command(**_CMD_KW).startswith("curl -fsSL ")


def test_https_on_443_has_no_port_in_command():
    cmd = get_install_command(**{**_CMD_KW, "port": 443})
    assert ":443" not in cmd and ":8000" not in cmd
    assert "--server https://siem.example.com " in cmd
