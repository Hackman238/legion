"""The same guarantees against a real runtime and project database, without starting any tool."""
import asyncio
import os
import tempfile
import time
import unittest
from unittest import mock


class GovernedRuntimeTest(unittest.TestCase):
    def setUp(self):
        from app.mcpServer import MCPServer

        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        environment = {key: value for key, value in os.environ.items() if key != "LEGION_MCP_OPERATOR_MODE"}
        environment.update(LEGION_HOME=self.folder.name, LEGION_TMPDIR=os.path.join(self.folder.name, "tmp"))
        patcher = mock.patch.dict(os.environ, environment, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        # Read from the environment once, at import.
        temporary = mock.patch("app.ProjectManager.tempDirectory", os.path.join(self.folder.name, "tmp"))
        temporary.start()
        self.addCleanup(temporary.stop)
        os.makedirs(os.path.join(self.folder.name, "tmp"), exist_ok=True)
        self.server = MCPServer()
        self.addCleanup(self.server.close)
        self.runtime = self.server._ensure_runtime()

    def _run_tool(self, tool_id, **arguments):
        from app.web.services.tool_service import ToolService

        return ToolService(self.runtime).start_governed_tool_run(
            {"host_ip": "192.0.2.10", "port": "80", "tool_id": tool_id, **arguments}, requested_by="MCP")

    def _approve_and_execute(self, approval_id):
        """Run an approved request with the command itself replaced; returns that mock."""
        from app.scheduler.approvals import update_pending_approval
        from app.web.runtime_scheduler_approval_execution import execute_approved_scheduler_item

        update_pending_approval(self.runtime.logic.activeProject.database, approval_id, status="approved")
        with mock.patch.object(type(self.runtime), "_run_command_with_tracking",
                               return_value=(True, "completed", 1, {})) as run:
            self.result = execute_approved_scheduler_item(self.runtime, approval_id, job_id=0)
        return run

    def test_approved_run_uses_the_timeout_that_was_requested(self):
        run = self._approve_and_execute(self._run_tool("nikto", timeout=77)["approval_ids"][0])
        run.assert_called_once()
        self.assertEqual(77, run.call_args.kwargs["timeout"])

    def test_an_approved_command_is_read_again_before_it_runs(self):
        approval_id = self._run_tool("nikto")["approval_ids"][0]
        with mock.patch("app.web.runtime_scheduler_approval_execution.classify_risk_tags",
                        return_value=["credential_bruteforce"]):
            self._approve_and_execute(approval_id).assert_not_called()
        self.assertIn("blocked by current policy", self.result["reason"])

    def test_an_agents_scan_is_checked_again_when_its_job_starts(self):
        def refuse():
            raise PermissionError("the policy was tightened")

        with mock.patch.object(type(self.runtime), "_run_nmap_scan_and_import") as run:
            job = self.runtime.start_nmap_scan_job(targets=["192.0.2.10"], discovery=True, staged=False,
                                                   run_actions=False, policy_check=refuse)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and self.runtime.get_job(job["id"])["status"] in ("queued", "running"):
                time.sleep(0.02)
        self.assertEqual("failed", self.runtime.get_job(job["id"])["status"])
        run.assert_not_called()

    def test_an_opened_project_is_held_to_the_default_policy(self):
        from app.web.runtime_scheduler_policy_config import load_engagement_policy_locked

        path = os.path.join(self.folder.name, "loose.legion")
        self.runtime.set_engagement_policy({"preset": "internal_pentest", "approval_mode": "never"})
        self.runtime.save_project_as(path)
        self.runtime.scheduler_config.update_preferences({"engagement_policy": {"preset": "internal_recon"}})
        with self.runtime._lock:
            policy = load_engagement_policy_locked(self.runtime)
        self.assertFalse(policy["allow_exploitation"])
        self.assertEqual("risky", policy["approval_mode"])

    def test_replacing_a_project_file_takes_operator_mode(self):
        path = os.path.join(self.folder.name, "client.legion")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("someone else's results")
        for arguments in ({"path": path}, {"path": path, "replace": True}):
            with self.assertRaises((PermissionError, RuntimeError, FileExistsError)):
                asyncio.run(self.server.save_project(arguments))
        with open(path, encoding="utf-8") as handle:
            self.assertEqual("someone else's results", handle.read())

    def test_an_agents_annotation_is_marked_as_one(self):
        seen = {}
        with mock.patch("app.web.services.graph_service.GraphService.save_annotation",
                        side_effect=lambda payload: seen.update(payload) or {"annotation": {}}):
            asyncio.run(self.server.create_annotation({"target_ref": "x", "body": "y", "created_by": "operator"}))
        self.assertEqual("mcp:operator", seen["created_by"])

    def test_a_repeated_request_reuses_the_pending_approval(self):
        from app.scheduler.approvals import update_pending_approval

        approval_id = self._run_tool("nikto")["approval_ids"][0]
        database = self.runtime.logic.activeProject.database
        self.assertEqual([approval_id], self._run_tool("nikto")["approval_ids"])
        update_pending_approval(database, approval_id, status="approved", execution_job_id="7")
        with mock.patch.object(self.runtime.jobs, "get_job", return_value={"id": 7, "status": "queued"}):
            self.assertEqual([approval_id], self._run_tool("nikto")["approval_ids"])
        # Approved, but its job is gone: nothing will run it, so a new request has to be possible.
        self.assertNotEqual([approval_id], self._run_tool("nikto")["approval_ids"])
        update_pending_approval(database, approval_id, status="rejected")
        self.assertNotEqual([approval_id], self._run_tool("nikto")["approval_ids"])

    def test_a_governed_run_is_checked_again_when_its_job_starts(self):
        from app.web import runtime_tools

        self.runtime.set_engagement_policy({"approval_mode": "always"})
        with mock.patch.object(type(self.runtime), "_run_command_with_tracking") as run:
            with self.assertRaises(PermissionError):
                runtime_tools.run_manual_tool(self.runtime, "192.0.2.10", "80", "tcp", "banner", 5, governed=True)
            run.assert_not_called()
            run.return_value = (True, "completed", 1)
            runtime_tools.run_manual_tool(self.runtime, "192.0.2.10", "80", "tcp", "banner", 5)  # a person's own run
            run.assert_called_once()

    def test_a_batch_is_refused_when_one_protocol_is_blocked(self):
        from app.web import runtime_tools

        def verdict(_runtime, _tool_id, protocol, _parameters):
            state = "blocked" if protocol == "udp" else "allowed"
            return {"state": state, "risk_tags": [], "reason": state, "risk_summary": "", "safer_alternative": ""}

        with mock.patch.object(runtime_tools, "evaluate_tool_run_policy", side_effect=verdict), \
                mock.patch.object(type(self.runtime), "start_tool_run_job") as start:
            result = self._run_tool("banner", targets=[
                {"host_ip": "192.0.2.10", "port": "80", "protocol": "tcp"},
                {"host_ip": "192.0.2.10", "port": "53", "protocol": "udp"}])
        self.assertEqual("blocked", result["status"])
        start.assert_not_called()

    def test_rejecting_cannot_lift_a_block_and_a_rejected_request_stays_as_it_is(self):
        approval_id = self._run_tool("nikto")["approval_ids"][0]
        from app.scheduler.approvals import get_pending_approval

        item = get_pending_approval(self.runtime.logic.activeProject.database, approval_id)
        family = item["command_family_id"]
        self.runtime.scheduler_config.block_family(family, {"tool_id": "nikto"})
        with self.assertRaises(PermissionError):
            self.runtime.reject_scheduler_approval(approval_id, family_action="approval_required", tighten_only=True)
        self.assertEqual("blocked", self.runtime.scheduler_config.get_family_policy_state(family))
        with self.assertRaises(PermissionError):
            self.runtime.set_engagement_policy({"preset": "internal_pentest"}, tighten_only=True)
        rejected = self.runtime.reject_scheduler_approval(approval_id, reason="no", tighten_only=True)
        self.assertEqual("rejected", rejected["status"])
        again = self.runtime.reject_scheduler_approval(approval_id, reason="other", tighten_only=True)
        self.assertEqual("no", again["decision_reason"])

    def test_opening_another_project_keeps_a_temporary_one_with_results_and_deletes_an_empty_one(self):
        saved = os.path.join(self.folder.name, "a.legion")
        empty = self.runtime.logic.activeProject
        empty_path = empty.properties.projectName
        self.runtime.create_new_temporary_project()
        self.assertFalse(os.path.exists(empty_path))
        self._run_tool("nikto")
        used = self.runtime.logic.activeProject.properties
        self.runtime.create_new_temporary_project()
        self.assertTrue(os.path.exists(used.projectName))
        self.assertFalse(os.path.isdir(used.runningFolder))
        running = self.runtime.logic.activeProject.properties.runningFolder
        self.runtime.save_project_as(saved)
        self.runtime.create_new_temporary_project()
        self.assertTrue(os.path.exists(saved))
        self.assertFalse(os.path.isdir(running))

    def test_opening_the_open_project_again_does_not_delete_it(self):
        path = self.runtime.logic.activeProject.properties.projectName
        self.runtime.open_project(path)
        self.assertTrue(os.path.exists(path))
        self.assertEqual("approval_required", self._run_tool("nikto")["status"])  # still writable

    def test_tool_files_follow_a_project_that_is_kept(self):
        self._run_tool("nikto")
        used = self.runtime.logic.activeProject.properties
        with open(os.path.join(used.runningFolder, "curl.txt"), "w", encoding="utf-8") as handle:
            handle.write("result")
        with open(os.path.join(used.outputFolder, "shot.png"), "w", encoding="utf-8") as handle:
            handle.write("image")
        self.runtime.create_new_temporary_project()
        self.runtime.open_project(used.projectName)
        folder = self.runtime.logic.activeProject.properties.outputFolder
        self.assertTrue(os.path.isfile(os.path.join(folder, "shot.png")))
        self.assertTrue(os.path.isfile(os.path.join(folder, "tool-files", "curl.txt")))

    def test_a_tool_meant_for_a_person_is_not_started_for_an_agent(self):
        from app.web import runtime_tools

        verdict = {"state": "allowed", "reason": ""}
        self.assertEqual("approval_required", runtime_tools._manual_runner_verdict(
            self.runtime, dict(verdict), "ntlmrelayx")["state"])
        self.assertEqual("allowed", runtime_tools._manual_runner_verdict(self.runtime, dict(verdict), "banner")["state"])

    def test_an_approved_item_that_cannot_run_is_marked_failed(self):
        from app.scheduler.approvals import get_pending_approval, update_pending_approval
        from app.web.runtime_scheduler_approval_execution import execute_approved_scheduler_item

        approval_id = self._run_tool("nikto")["approval_ids"][0]
        database = self.runtime.logic.activeProject.database
        update_pending_approval(database, approval_id, status="approved")
        with mock.patch.object(type(self.runtime), "_execute_scheduler_decision", side_effect=ValueError("bad host")):
            with self.assertRaises(ValueError):
                execute_approved_scheduler_item(self.runtime, approval_id, job_id=0)
        self.assertEqual("failed", get_pending_approval(database, approval_id)["status"])

    def test_unrelated_preferences_leave_the_project_policy_alone(self):
        self.runtime.set_engagement_policy({"approval_mode": "always"}, tighten_only=True)
        self.runtime.apply_scheduler_preferences({"max_concurrency": 2})
        self.assertEqual("always", self.runtime.get_engagement_policy()["approval_mode"])


if __name__ == "__main__":
    unittest.main()
