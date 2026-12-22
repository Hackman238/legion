"""An agent, an imported report or a discovered name must not get a command past the policy or into the shell."""
import json
import os
import tempfile
import threading
import types
import unittest
from unittest import mock

import psutil


class TargetValidationTest(unittest.TestCase):
    def test_hosts_ports_and_protocols_carry_no_shell_syntax_or_options(self):
        from app.target_validation import is_safe_host, is_safe_port, is_safe_protocol, is_safe_scan_target

        for host in ("10.0.0.5", "10.0.0.0/24", "fe80::1%eth0", "2001:db8::/64", "srv_1.example.com", "bücher.example"):
            self.assertTrue(is_safe_host(host), host)
        for host in ("", "a b", "$(id)", "1.1.1.1;id", "-iL", "a\nb", "a|b", "`id`", "a'b", "a/../b", "fe80::1%$(id)"):
            self.assertFalse(is_safe_host(host), repr(host))
        for port, expected in (("80", True), ("1-1024,8080", True), ("", True), ("80;id", False), ("-p", False),
                               ("80\n", False)):
            self.assertEqual(expected, is_safe_port(port), repr(port))
        self.assertFalse(is_safe_protocol("tcp;id"))
        for target in ("10.0.0.1-50", "10.0.*.1", "[::1]"):
            self.assertTrue(is_safe_scan_target(target), target)
        for target in ("--script=ssh-brute", "-oN", "a;b", "a b", "$x"):
            self.assertFalse(is_safe_scan_target(target), target)

    def test_manual_runs_and_scans_refuse_unsafe_targets_before_queueing(self):
        from app.web import runtime_tools
        from app.web.runtime_scan_planning import build_nmap_scan_plan
        from app.web.runtime_scan_targets import normalize_targets

        runtime = mock.MagicMock()
        for fields in ({"host_ip": "1.1.1.1;id"}, {"port": "80 -oN x"}, {"protocol": "tcp|id"}):
            values = {"host_ip": "10.0.0.5", "port": "80", "protocol": "tcp", "tool_id": "nikto", "timeout": 5}
            with self.assertRaises(ValueError):
                runtime_tools.start_tool_run_job(runtime, **{**values, **fields})
        with self.assertRaises(ValueError):
            normalize_targets(["10.0.0.1", "--script=ssh-brute"])
        with self.assertRaises(ValueError):
            build_nmap_scan_plan(
                runtime, targets=["-iL/etc/passwd"], discovery=True, staged=False, nmap_path="", nmap_args="",
                output_prefix="x", scan_mode="easy", scan_options={})

    def test_imported_report_skips_entries_that_are_not_hosts_or_ports(self):
        from parsers.Parser import parseNmapReport

        xml = ('<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>'
               '<ports><port protocol="tcp" portid="80"><state state="open"/></port>'
               '<port protocol="tcp" portid="1;id"><state state="open"/></port></ports></host></nmaprun>')
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "r.xml")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(xml)
            host = parseNmapReport(path).getAllHosts()[0]
            self.assertEqual(["80"], [port.portId for port in host.all_ports()])


class NmapRiskTest(unittest.TestCase):
    def _tags(self, command):
        from app.scheduler.risk import classify_risk_tags

        return set(classify_risk_tags(command, tool_id="nmap"))

    def test_script_selection_is_read_the_way_nmap_reads_it(self):
        for selection in ("ssh-brute", "'ssh-*'", "ssh-br''ute", "intrusive", "all", "'not safe'", "'((('"):
            for form in (f"--script {selection}", f"--script={selection}"):
                self.assertIn("credential_bruteforce", self._tags(f"nmap {form} 10.0.0.5"), form)
        for selection in ("http-shellshock", "ftp-vsftpd-backdoor", "exploit"):
            self.assertIn("exploit_execution", self._tags(f"nmap --script {selection} 10.0.0.5"), selection)
        for harmless in ("--script default", "--script 'default and safe'", "-sC", "--max-rate 100",
                         "--script http-title"):
            self.assertEqual(set(), self._tags(f"nmap {harmless} 10.0.0.5"), harmless)

    def test_expressions_follow_nmaps_own_grammar(self):
        # `true` is a keyword, and `and` binds no tighter than `or`: this one selects everything that is not safe.
        for selection in ("true", "'not (safe and safe or *)'", "'not false'", "'not SSH-BRUTE'", "'+ssh-brute'"):
            self.assertIn("credential_bruteforce", self._tags(f"nmap --script {selection} h"), selection)
        self.assertIn("exploit_execution", self._tags("nmap --script 'vuln and exploit' h"))
        self.assertIn("service_instability", self._tags("nmap --script 'smb-vuln-*' h"))  # several crash the target
        self.assertIn("exploit_execution", self._tags("nmap --script ssh-run h"))
        self.assertEqual(set(), self._tags("nmap --script false h"))
        self.assertEqual(set(), self._tags("nmap --script vuln,vulners h"))  # the stock sweep

    def test_script_arguments_cannot_hide_a_file(self):
        from app.scheduler.nmap_risk import agent_nmap_arguments

        for accepted in ("http-auth.path=/login", "http-enum.basepath=/x/,http.useragent=Mozilla/5.0", "mincvss=5.0",
                         "smbuser=a, smbpass=b", "unsafe=1"):
            agent_nmap_arguments(f"--script-args '{accepted}'")
        for refused in ("http-put.url=/x\nhttp-put.file=/etc/passwd", '"http-put.file"="id_rsa"', "x={file=/etc/passwd}",
                        "http-enum.fingerprints=evil.lua", "hostmap.prefix=x", "path=/etc", "cics-enum.path=/tmp",
                        "newtargets", "user=/etc/passwd"):
            with self.assertRaises(ValueError, msg=refused):
                agent_nmap_arguments(f"--script-args '{refused}'")
        for refused in ("-T 5x", "--min-parallelism +300", "--min-rate 1e9"):
            with self.assertRaises(ValueError, msg=refused):
                agent_nmap_arguments(refused)

    def test_timing_rates_and_unsafe_arguments(self):
        for flags in ("-T5", "-T 5", "-Tinsane", "--min-rate 10000", "-T 50", "-nT5", "--min-parallelism +300",
                      "--min-parallelism=300x"):
            self.assertIn("network_flooding", self._tags(f"nmap {flags} 10.0.0.5"), flags)
        for arguments in ("unsafe=1", "'x=1, unsafe = true'"):
            self.assertIn("service_instability", self._tags(f"nmap --script safe --script-args {arguments} h"), arguments)

    def test_only_listed_options_reach_nmap_from_an_agent(self):
        from app.scheduler.nmap_risk import agent_nmap_arguments

        agent_nmap_arguments("-Pn -p1-1000,U:53 -sSU --script http-title --script-args http.useragent=x")
        for refused in ("-oN x", "-oX/tmp/x", "-iL /etc/passwd", "--scr ssh-brute", "-script ssh-brute",
                        "--script /tmp/x.nse", "--script ./x", "--script-args-file x", "--datadir /tmp",
                        "--proxies http://x", "-D RND:5", "-S 1.2.3.4", "10.0.0.9", "--resume x",
                        "--script-args http-put.file=/etc/passwd", "--stylesheet x", "--excludefile x"):
            with self.assertRaises(ValueError, msg=refused):
                agent_nmap_arguments(refused)

    def test_stock_scans_stay_allowed_under_the_default_policy(self):
        from app.web.services.scan_service import ScanService

        runtime = mock.MagicMock()
        runtime.scheduler_config.get_family_policy_state.return_value = ""
        runtime.scheduler_config.is_family_preapproved.return_value = False
        with mock.patch("app.web.runtime_tools.evaluate_command_policy",
                        side_effect=lambda _r, command, **_k: self._judge(command)):
            runtime.start_nmap_scan_job.return_value = {"id": 1}
            for mode in ("easy", "hard", "legacy"):
                for options in ({}, {"vuln_scripts": True}):
                    result = ScanService(runtime).start_governed_nmap_scan(
                        {"targets": ["ssh-brute.example"], "scan_mode": mode, "scan_options": options})
                    self.assertEqual("accepted", result["status"], (mode, options, result["policy"]))

    @staticmethod
    def _judge(command):
        from app.scheduler.policy import normalize_engagement_policy
        from app.scheduler.policy_engine import evaluate_policy_for_risk_tags
        from app.scheduler.risk import classify_risk_tags

        tags = classify_risk_tags(command, tool_id="nmap")
        decision = evaluate_policy_for_risk_tags(tags, normalize_engagement_policy({"preset": "internal_recon"}))
        return {"state": decision.state, "risk_tags": tags, "reason": decision.reason,
                "risk_summary": "", "safer_alternative": ""}


class PolicyCeilingTest(unittest.TestCase):
    def test_a_policy_is_limited_field_by_field(self):
        from app.scheduler.policy import limit_engagement_policy, normalize_engagement_policy
        from app.scheduler.policy_engine import policy_loosenings

        ceiling = normalize_engagement_policy({"preset": "internal_recon"})
        loose = normalize_engagement_policy({
            "preset": "internal_pentest", "credential_attack_mode": "allowed", "approval_mode": "never"})
        limited = limit_engagement_policy(loose, ceiling)
        self.assertEqual("blocked", limited.credential_attack_mode)
        self.assertEqual("risky", limited.approval_mode)
        self.assertFalse(limited.allow_exploitation)
        strict = normalize_engagement_policy({"preset": "internal_recon", "approval_mode": "always"})
        self.assertEqual("always", limit_engagement_policy(strict, ceiling).approval_mode)
        self.assertTrue(policy_loosenings(
            normalize_engagement_policy({"preset": "internal_recon", "runner_preference": "manual"}), ceiling))

    def test_false_as_text_is_not_permission(self):
        from app.scheduler.policy import normalize_engagement_policy

        policy = normalize_engagement_policy(
            {"preset": "custom", "custom_overrides": {"allow_persistence": "false", "allow_destructive": "yes"}})
        self.assertFalse(policy.custom_overrides.get("allow_persistence", False))


class SchedulerConfigReloadTest(unittest.TestCase):
    def test_a_change_by_another_process_is_seen_and_not_lost(self):
        from app.scheduler.config import SchedulerConfigManager

        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "scheduler-ai.json")
            agent, web = SchedulerConfigManager(config_path=path), SchedulerConfigManager(config_path=path)
            agent.load()
            web.load()
            web.update_preferences({"engagement_policy": {"preset": "internal_recon", "approval_mode": "always"}})
            self.assertEqual("always", agent.load()["engagement_policy"]["approval_mode"])
            agent.update_preferences({"max_concurrency": 3})
            self.assertEqual("always", web.load()["engagement_policy"]["approval_mode"])
            self.assertEqual(3, int(web.load()["max_concurrency"]))
            web.update_preferences({"engagement_policy": {"preset": "internal_recon"}})  # a preset means its defaults
            self.assertEqual("risky", agent.load()["engagement_policy"]["approval_mode"])


    def test_readers_never_undo_a_change(self):
        from app.scheduler.config import SchedulerConfigManager

        with tempfile.TemporaryDirectory() as tmpdir:
            manager = SchedulerConfigManager(config_path=os.path.join(tmpdir, "scheduler-ai.json"))
            manager.load()
            stop = threading.Event()

            def _read():
                while not stop.is_set():
                    manager.load()

            readers = [threading.Thread(target=_read) for _ in range(3)]
            for reader in readers:
                reader.start()
            try:
                for number in range(60):
                    manager.block_family(f"family-{number}", {"tool_id": "x"})
            finally:
                stop.set()
                for reader in readers:
                    reader.join()
            stored = SchedulerConfigManager(config_path=manager.config_path)
            self.assertEqual({"blocked"}, {stored.get_family_policy_state(f"family-{n}") for n in range(60)})

    def test_a_change_that_could_not_be_saved_is_not_in_force(self):
        from app.scheduler.config import SchedulerConfigManager

        with tempfile.TemporaryDirectory() as tmpdir:
            manager = SchedulerConfigManager(config_path=os.path.join(tmpdir, "scheduler-ai.json"))
            manager.block_family("f", {"tool_id": "x"})
            with mock.patch("app.scheduler.config.os.replace", side_effect=OSError("read-only")):
                with self.assertRaises(OSError):
                    manager.clear_family_policy("f")
            self.assertEqual("blocked", manager.get_family_policy_state("f"))


class TargetListTest(unittest.TestCase):
    def test_common_list_forms_are_read_and_options_are_not(self):
        from app.cli_utils import read_target_file, split_target_line

        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "targets.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("# list\n192.0.2.*\n192.0.2.1,3\n[2001:db8::1]\nexample.com:8443\nh1, h2\n"
                             "192.0.2.5 # gateway\nhttps://a.example/x,y\n-oN /tmp/zz\na;b\n2001:db8::5\n")
            targets, refused = read_target_file(path)
        self.assertEqual(["192.0.2,3.1"], split_target_line("192.0.2,3.1"))  # not 192.0.2 and 3.1 (3.0.0.1)
        self.assertEqual(["192.0.2,3.0/24"], split_target_line("192.0.2,3.0/24"))
        self.assertEqual(["192.0.2.1", "192.0.2.0/28"], split_target_line("192.0.2.1, 192.0.2.0/28"))
        self.assertEqual(["192.0.2.0/24", "192.0.2.1,3", "2001:db8::1", "example.com", "h1", "h2", "192.0.2.5",
                          "a.example", "2001:db8::5"], targets)
        self.assertEqual(["-oN /tmp/zz", "a;b"], refused)


class EnvironmentKeyTest(unittest.TestCase):
    def test_a_key_from_the_environment_needs_no_keyring_and_is_not_stored(self):
        from app.scheduler.config import SchedulerConfigManager

        with tempfile.TemporaryDirectory() as tmpdir, \
                mock.patch("app.core.secret_store.SecretStore.write_available", return_value=False), \
                mock.patch.dict(os.environ, {"SHODAN_API_KEY": "from-env", "OPENAI_API_KEY": "from-env-too"}):
            path = os.path.join(tmpdir, "scheduler-ai.json")
            manager = SchedulerConfigManager(config_path=path)
            manager.load()
            manager.block_family("f", {"tool_id": "x"})
            self.assertEqual("from-env", manager.load()["integrations"]["shodan"]["api_key"])
            with open(path, encoding="utf-8") as handle:
                self.assertNotIn("from-env", handle.read())


class RunnerAndPathTest(unittest.TestCase):
    def test_manual_preference_wins_over_a_declared_browser_runner(self):
        from app.web import runtime_tools

        runtime = types.SimpleNamespace(
            _lock=threading.RLock(), _load_engagement_policy_locked=lambda **_k: {"runner_preference": "manual"})
        self.assertEqual("manual", runtime_tools.runner_type_for_approval_item(runtime, {"tool_id": "screenshooter"}))

    def test_chaos_key_never_reaches_a_stored_command(self):
        from app.web import runtime_process_parsing

        redact = next(getattr(runtime_process_parsing, name) for name in dir(runtime_process_parsing)
                      if "redact" in name and callable(getattr(runtime_process_parsing, name)))
        self.assertNotIn("s3cret-key", redact("chaos -d example.com -key s3cret-key -silent"))


class McpServerBehaviourTest(unittest.TestCase):
    def test_messages_that_get_no_answer(self):
        import asyncio
        from app.mcpServer import MCPServer

        runtime = mock.MagicMock()
        server = MCPServer(runtime=runtime)
        for message in ({"jsonrpc": "2.0", "method": "notifications/initialized"},
                        {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "run_scheduler", "arguments": {}}}):
            self.assertIsNone(asyncio.run(server.handle_request(message)))
        self.assertEqual([], runtime.mock_calls)

    def test_end_of_input_stops_the_scan_that_is_running(self):
        import subprocess
        import sys
        import time

        repo = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
        with tempfile.TemporaryDirectory() as home:
            pid_file = os.path.join(home, "pid")
            nmap = os.path.join(home, "nmap")
            with open(nmap, "w", encoding="utf-8") as handle:
                # Ignores SIGTERM, as some tools do, so asking politely is not enough.
                handle.write(f"#!/bin/sh\ntrap '' TERM\necho $$ > {pid_file}\nwhile :; do sleep 0.2; done\n")
            os.chmod(nmap, 0o755)
            env = {key: value for key, value in os.environ.items() if key != "LEGION_MCP_OPERATOR_MODE"}
            env.update(LEGION_HOME=home, LEGION_TMPDIR=os.path.join(home, "tmp"), PATH=home + os.pathsep + env["PATH"])
            server = subprocess.Popen(
                [sys.executable, os.path.join(repo, "legion.py"), "--mcp-server"], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
            try:
                server.stdin.write((json.dumps({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "run_discovery", "arguments": {"target": "192.0.2.10"}}}) + "\n").encode())
                server.stdin.flush()
                answer = json.loads(server.stdout.readline())["result"]["structuredContent"]
                self.assertEqual("accepted", answer["status"])
                deadline = time.monotonic() + 30
                while not (os.path.exists(pid_file) and os.path.getsize(pid_file)) and time.monotonic() < deadline:
                    time.sleep(0.05)
                with open(pid_file, encoding="utf-8") as handle:
                    pid = int(handle.read())
                server.stdin.close()
                self.assertEqual(0, server.wait(30))
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and self._alive(pid):
                    time.sleep(0.05)
                self.assertFalse(self._alive(pid), "nmap outlived the MCP server")
            finally:
                if server.poll() is None:
                    server.kill()
                    server.wait()
                server.stdout.close()

    @staticmethod
    def _alive(pid):
        try:
            return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
        except psutil.NoSuchProcess:
            return False


if __name__ == "__main__":
    unittest.main()
