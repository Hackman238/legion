from __future__ import annotations

from typing import Any, Dict

from app.scheduler.nmap_risk import agent_nmap_arguments
from app.web.runtime_scan_planning import build_nmap_scan_plan
from app.web.runtime_scan_targets import normalize_targets
from app.web.scan_schema import (
    DiscoveryRequest,
    NmapImportRequest,
    NmapScanRequest,
    PassiveCaptureRequest,
    SubnetRescanRequest,
    TargetsImportRequest,
)
from app.web.response_schema import AcceptedJobResponse, ScanHistoryResponse


class ScanService:
    def __init__(self, runtime):
        self.runtime = runtime

    def import_targets(self, payload: Any) -> Dict[str, Any]:
        request = TargetsImportRequest.from_payload(payload)
        if not request.path:
            raise ValueError("Targets file path is required.")
        job = self.runtime.start_targets_import_job(request.path)
        return AcceptedJobResponse.from_job(job).to_dict()

    def import_nmap_xml(self, payload: Any) -> Dict[str, Any]:
        request = NmapImportRequest.from_payload(payload)
        if not request.path:
            raise ValueError("Nmap XML path is required.")
        job = self.runtime.start_nmap_xml_import_job(request.path, run_actions=request.run_actions)
        return AcceptedJobResponse.from_job(job).to_dict()

    def start_governed_nmap_scan(self, payload: Any, *, approvals_delegated: bool = False) -> Dict[str, Any]:
        """An nmap scan asked for by an agent: the arguments are checked, then the scan as a whole is judged.

        `nmap_args` is limited to options that cannot read or write files or hide where the scan comes from
        (nmap_risk.agent_nmap_arguments). The commands the scan will run are then classified like any scheduler
        command, so timing, script and aggressive options count wherever they were set. Blocked means refused.
        Approval-required means refused too, unless the operator has delegated approvals to the agent: a scan has
        no approval record a person could act on later, so the agent is told to drop the risky arguments or have
        the operator start the scan. `nmap_path` is never taken from the caller; the configured nmap is used.
        """
        source = dict(payload) if isinstance(payload, dict) else {}
        source.pop("nmap_path", None)
        request = NmapScanRequest.from_payload(source)
        agent_nmap_arguments(request.nmap_args)
        normalize_targets(request.targets)  # refuses anything that is not a target before the policy is asked

        def verdict():
            return self._scan_policy(request)

        def is_refused(state: str) -> bool:
            return state == "blocked" or (state == "approval_required" and not approvals_delegated)

        def policy_check() -> None:
            now = verdict()
            if is_refused(now["state"]):
                raise PermissionError(
                    f"Not run: the engagement policy no longer allows this scan ({now['state']}: {now['reason']})."
                )

        policy = verdict()
        if is_refused(policy["state"]):
            return {"status": policy["state"], "job": None, "policy": policy}
        result = self._start_nmap_scan(request, policy_check=policy_check)
        result["policy"] = policy
        return result

    def _scan_policy(self, request: NmapScanRequest) -> Dict[str, Any]:
        """The strictest verdict over the commands this scan will run."""
        from app.web import runtime_tools

        plan = build_nmap_scan_plan(
            self.runtime,
            targets=["192.0.2.1"],  # a host name must not look like a tool to the classifier
            discovery=request.discovery,
            staged=request.staged,
            nmap_path="",
            nmap_args=request.nmap_args,
            output_prefix="legion-policy-check",
            scan_mode=request.scan_mode,
            scan_options=request.scan_options,
        )
        strictness = {"allowed": 0, "approval_required": 1, "blocked": 2}
        verdicts = [
            runtime_tools.evaluate_command_policy(
                # Whatever the configured binary is called, it is nmap.
                self.runtime, " ".join(["nmap", *stage["arguments"]]), tool_id="nmap", label="Nmap scan",
            )
            for stage in plan["stages"]
        ]
        verdict = max(verdicts, key=lambda item: strictness.get(item["state"], 2))
        return {
            key: verdict[key] for key in ("state", "risk_tags", "reason", "risk_summary", "safer_alternative")
        }

    def nmap_scan(self, payload: Any) -> Dict[str, Any]:
        return self._start_nmap_scan(NmapScanRequest.from_payload(payload))

    def _start_nmap_scan(self, request: NmapScanRequest, **options: Any) -> Dict[str, Any]:
        job = self.runtime.start_nmap_scan_job(
            targets=request.targets,
            discovery=request.discovery,
            staged=request.staged,
            run_actions=request.run_actions,
            nmap_path=request.nmap_path,
            nmap_args=request.nmap_args,
            scan_mode=request.scan_mode,
            scan_options=request.scan_options,
            **options,
        )
        return AcceptedJobResponse.from_job(job).to_dict()

    def get_network_interfaces(self) -> Dict[str, Any]:
        return self.runtime.get_capture_interface_inventory()

    def passive_capture(self, payload: Any) -> Dict[str, Any]:
        request = PassiveCaptureRequest.from_payload(payload)
        job = self.runtime.start_passive_capture_scan_job(
            interface_name=request.interface_name,
            duration_minutes=request.duration_minutes,
            run_actions=request.run_actions,
        )
        return AcceptedJobResponse.from_job(job).to_dict()

    def host_rescan(self, host_id: int) -> Dict[str, Any]:
        job = self.runtime.start_host_rescan_job(int(host_id))
        return AcceptedJobResponse.from_job(job).to_dict()

    def subnet_rescan(self, payload: Any) -> Dict[str, Any]:
        request = SubnetRescanRequest.from_payload(payload)
        if not request.subnet:
            raise ValueError("Subnet is required.")
        job = self.runtime.start_subnet_rescan_job(request.subnet)
        return AcceptedJobResponse.from_job(job).to_dict()

    def scan_history(self, limit: Any) -> Dict[str, Any]:
        try:
            resolved_limit = int(limit)
        except (TypeError, ValueError):
            resolved_limit = 100
        resolved_limit = max(1, min(resolved_limit, 1000))
        return ScanHistoryResponse.from_scans(self.runtime.get_scan_history(limit=resolved_limit)).to_dict()

    def rerun_scan(self, submission_id: int) -> Dict[str, Any]:
        job = self.runtime.rerun_scan_submission(int(submission_id))
        return AcceptedJobResponse.from_job(job).to_dict()

    def run_discovery(self, payload: Any, *, approvals_delegated: bool = False) -> Dict[str, Any]:
        """The stock service scan of one target, as a background job, under the same policy as any agent's scan."""
        request = DiscoveryRequest.from_payload(payload)
        return self.start_governed_nmap_scan(
            {"targets": [request.target], "run_actions": request.run_actions},
            approvals_delegated=approvals_delegated,
        )
