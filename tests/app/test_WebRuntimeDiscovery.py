import unittest
from unittest import mock


class ScanServiceDiscoveryTest(unittest.TestCase):
    """run_discovery is a queued, policy-checked scan like any other an agent starts."""

    def _run(self, state, **kwargs):
        from app.web.services.scan_service import ScanService

        runtime = mock.MagicMock()
        runtime.start_nmap_scan_job.return_value = {"id": 5, "status": "queued"}
        verdict = {"state": state, "risk_tags": [], "reason": "", "risk_summary": "", "safer_alternative": ""}
        with mock.patch("app.web.runtime_tools.evaluate_command_policy", return_value=verdict):
            return runtime, ScanService(runtime).run_discovery({"target": "10.0.0.5", "run_actions": True}, **kwargs)

    def test_discovery_queues_a_job(self):
        runtime, result = self._run("allowed")
        self.assertEqual(("accepted", 5), (result["status"], result["job"]["id"]))
        call = runtime.start_nmap_scan_job.call_args.kwargs
        self.assertEqual((["10.0.0.5"], True, True, False), (
            call["targets"], call["run_actions"], call["discovery"], call["staged"]))

    def test_discovery_is_refused_when_the_policy_does_not_allow_it(self):
        for state in ("blocked", "approval_required"):
            runtime, result = self._run(state)
            self.assertEqual((state, None), (result["status"], result["job"]))
            runtime.start_nmap_scan_job.assert_not_called()
        _runtime, result = self._run("approval_required", approvals_delegated=True)
        self.assertEqual("accepted", result["status"])


if __name__ == "__main__":
    unittest.main()
