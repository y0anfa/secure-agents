import os
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import demo_tools
import pytest
from demo_tools import echo, explode, fetch, hog, large_structured, not_json, peek_env, slow, whoami

from secure_agents import InProcess, SandboxError, Subprocess, ToolError
from secure_agents.sandbox import Egress, EgressDenied, _install_egress_guard, unenforced_limits
from secure_agents.tools import Tool


@pytest.fixture
def box():
    return Subprocess(timeout_s=10, memory_mb=256, cpu_s=5)


# -- in-process ------------------------------------------------------------


def test_in_process_runs_and_reports_failures():
    assert InProcess().execute(echo, {"text": "hi"}, {}) == "hi"
    with pytest.raises(ToolError, match="ValueError: boom"):
        InProcess().execute(explode, {}, {})


def test_in_process_names_itself_honestly():
    assert "no isolation" in InProcess().describe()


# -- subprocess ------------------------------------------------------------


def test_subprocess_runs_a_tool(box):
    assert box.execute(echo, {"text": "hello"}, {}) == "hello"


def test_a_tool_that_raises_becomes_a_tool_error(box):
    with pytest.raises(ToolError, match="ValueError: boom"):
        box.execute(explode, {}, {})


def test_a_slow_tool_is_killed(box):
    box.timeout_s = 1
    with pytest.raises(SandboxError, match="time limit"):
        box.execute(slow, {"seconds": 10}, {})


@pytest.mark.skipif(
    "memory_mb" in unenforced_limits(),
    reason="this platform accepts RLIMIT_AS and ignores it; see Subprocess.describe()",
)
def test_a_greedy_tool_hits_the_memory_limit():
    box = Subprocess(timeout_s=20, memory_mb=128)
    with pytest.raises(SandboxError):
        box.execute(hog, {}, {})


# -- honest limits ---------------------------------------------------------


def test_describe_names_a_limit_the_platform_will_not_enforce(monkeypatch):
    """describe() goes into the audit log, so it must not claim a cap that is
    not in force. Darwin accepts RLIMIT_AS and ignores it."""
    monkeypatch.setattr(sys, "platform", "darwin")
    text = Subprocess(memory_mb=512).describe()
    assert "512MB NOT ENFORCED on darwin" in text
    # The limits Darwin does honour are still reported plainly.
    assert "10s cpu," in text


def test_describe_claims_a_limit_only_where_it_applies(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    text = Subprocess(memory_mb=512).describe()
    assert "512MB," in text
    assert "NOT ENFORCED" not in text


def test_unenforced_limits_is_inspectable_per_platform():
    assert unenforced_limits("darwin") == frozenset({"memory_mb"})
    assert unenforced_limits("linux") == frozenset()


def test_the_unenforced_set_reaches_the_audit_log_through_describe(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    box = Subprocess()
    assert box.unenforced == frozenset({"memory_mb"})
    assert "NOT ENFORCED" in box.describe()


def test_a_limit_that_cannot_be_set_discards_the_result(monkeypatch):
    """Fail closed. Previously a setrlimit failure vanished into a bare
    except and the tool ran anyway, reported as if fully sandboxed."""
    import secure_agents.sandbox as sandbox_module

    real_loads = sandbox_module.json.loads

    def pretend_cpu_limit_failed(payload):
        message = real_loads(payload)
        if message.get("status") == "ok":
            message["unapplied"] = ["cpu_s"]
        return message

    monkeypatch.setattr(sandbox_module.json, "loads", pretend_cpu_limit_failed)
    with pytest.raises(SandboxError, match="cpu_s"):
        Subprocess(timeout_s=10).execute(echo, {"text": "hi"}, {})


def test_limits_that_do_apply_leave_unapplied_empty():
    # The normal path: nothing reported, so nothing discarded.
    assert Subprocess(timeout_s=10).execute(echo, {"text": "hi"}, {}) == "hi"


def test_the_parent_environment_is_not_inherited(box):
    os.environ["SECURE_AGENTS_LEAK_CHECK"] = "should-not-be-visible"
    try:
        assert box.execute(peek_env, {"name": "SECURE_AGENTS_LEAK_CHECK"}, {}) == "<unset>"
    finally:
        del os.environ["SECURE_AGENTS_LEAK_CHECK"]


def test_an_explicit_environment_is_passed_through():
    box = Subprocess(env={"MY_SETTING": "on", "PATH": os.environ.get("PATH", "")})
    assert box.execute(peek_env, {"name": "MY_SETTING"}, {}) == "on"


def test_a_result_that_is_not_json_is_an_error_not_a_pickle(box):
    with pytest.raises(ToolError, match="not JSON-serializable"):
        box.execute(not_json, {}, {})


def test_a_structured_subprocess_result_is_capped_before_return(box):
    result = box.execute(large_structured, {}, {})
    assert isinstance(result, str)
    assert len(result.encode("utf-8")) <= 256 * 1024
    assert "truncated" in result


def test_secrets_reach_the_tool_without_passing_through_the_model(box):
    result = box.execute(whoami, {}, {"DEMO_TOKEN": "sekret-value-123"})
    assert result == "authenticated with sekret-value-123"


def test_spawn_refuses_tools_defined_in_main(box):
    orphan = Tool(spec=echo.spec, fn=echo.fn, module="__main__", qualname="echo")
    with pytest.raises(SandboxError, match="__main__"):
        box.execute(orphan, {"text": "hi"}, {})


def test_fork_allows_tools_defined_in_main():
    box = Subprocess(start_method="fork", timeout_s=10)
    orphan = Tool(spec=echo.spec, fn=demo_tools.echo.fn, module="demo_tools", qualname="echo")
    assert box.execute(orphan, {"text": "hi"}, {}) == "hi"


# -- egress ----------------------------------------------------------------


def _install_fake_egress(monkeypatch, egress, responses):
    connections = []
    remaining = iter(responses)

    def fake_getaddrinfo(host, port, *args, **kwargs):
        addresses = next(remaining, responses[-1])
        family = socket.AF_INET6 if ":" in addresses[0] else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (address, port)) for address in addresses]

    def fake_connect(self, address):
        connections.append(address)

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", fake_connect)
    _install_egress_guard(egress)
    return connections


def test_egress_is_denied_by_default(box):
    with pytest.raises(EgressDenied, match="not allowed"):
        box.execute(fetch, {"url": "https://example.com/"}, {})


def test_egress_denies_hosts_outside_the_allowlist():
    box = Subprocess(timeout_s=10, egress=Egress.allow("api.example.com"))
    with pytest.raises(EgressDenied):
        box.execute(fetch, {"url": "https://evil.example.net/"}, {})


def test_egress_allows_listed_hosts():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        box = Subprocess(timeout_s=10, egress=Egress.allow("127.0.0.1"))
        assert box.execute(fetch, {"url": f"http://127.0.0.1:{port}/"}, {}) == "ok"
    finally:
        server.shutdown()


def test_egress_policy_describes_itself():
    assert Egress.deny_all().describe() == "no network"
    assert Egress.unrestricted().describe() == "unrestricted"
    assert Egress.allow("a.com", "b.com").describe() == "a.com, b.com"


def test_subdomain_wildcards():
    egress = Egress.allow(".example.com")
    assert egress.permits("api.example.com")
    assert not egress.permits("example.com.evil.net")
    assert not egress.permits(None)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "192.0.2.1",
        "::1",
        "fc00::1",
        "::ffff:127.0.0.1",
    ],
)
def test_egress_rejects_non_public_dns_answers(monkeypatch, address):
    _install_fake_egress(monkeypatch, Egress.allow("allowed.example"), [[address]])

    with pytest.raises(EgressDenied, match="non-public address"):
        socket.getaddrinfo("allowed.example", 443)


def test_egress_rejects_a_dns_answer_that_rebinds_to_loopback(monkeypatch):
    _install_fake_egress(
        monkeypatch,
        Egress.allow("allowed.example"),
        [["93.184.216.34"], ["127.0.0.1"]],
    )
    socket.getaddrinfo("allowed.example", 443)

    with pytest.raises(EgressDenied, match="non-public address"):
        socket.getaddrinfo("allowed.example", 443)


def test_egress_pins_resolved_addresses_to_their_port(monkeypatch):
    connections = _install_fake_egress(
        monkeypatch, Egress.allow("allowed.example"), [["93.184.216.34"]]
    )
    socket.getaddrinfo("allowed.example", 443)
    sock = socket.socket()
    try:
        with pytest.raises(EgressDenied):
            sock.connect(("93.184.216.34", 80))
        sock.connect(("93.184.216.34", 443))
    finally:
        sock.close()

    assert connections == [("93.184.216.34", 443)]


def test_egress_resolves_and_pins_direct_hostname_connections(monkeypatch):
    connections = _install_fake_egress(
        monkeypatch, Egress.allow("allowed.example"), [["93.184.216.34"]]
    )
    sock = socket.socket()
    try:
        sock.connect(("allowed.example", 443))
    finally:
        sock.close()

    assert connections == [("93.184.216.34", 443)]


def test_egress_rechecks_redirect_hosts():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", f"http://localhost:{self.server.server_address[1]}/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        box = Subprocess(timeout_s=10, egress=Egress.allow("127.0.0.1"))
        with pytest.raises(EgressDenied):
            box.execute(fetch, {"url": f"http://127.0.0.1:{port}/redirect"}, {})
    finally:
        server.shutdown()
