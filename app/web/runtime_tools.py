from __future__ import annotations

import os
import re
from typing import Any, Dict, Optional

from app.pipettes import find_pipette
from app.scheduler.approvals import ensure_scheduler_approval_table, list_pending_approvals
from app.scheduler.family import build_command_family_id
from app.scheduler.models import infer_runner_type
from app.scheduler.planner import ScheduledAction
from app.scheduler.policy_engine import evaluate_policy_for_risk_tags
from app.scheduler.risk import classify_risk_tags
from app.scheduler.runners import ContainerRunner
from app.screenshot_targets import apply_preferred_target_placeholders
from app.settings import AppSettings, Settings
from app.target_validation import require_safe_host, require_safe_port, require_safe_protocol
from app.timing import getTimestamp
from app.web.runtime_scheduler_approval_execution import active_execution_job_for_approval
from app.web.runtime_tool_catalog import (
    get_workspace_tool_targets,
    get_workspace_tools,
    get_workspace_tools_page,
    tool_run_stats,
    workspace_tools_rows,
)


def get_settings(runtime) -> Settings:
    return runtime.settings


def find_port_action(settings: Settings, tool_id: str):
    for action in settings.portActions:
        if str(action[1]) == str(tool_id):
            return action
    pipette = find_pipette(tool_id)
    if pipette is not None:
        return pipette.as_port_action()
    return None


def find_command_template_for_tool(runtime, settings: Settings, tool_id: str) -> str:
    action = find_port_action(settings, tool_id)
    if not action:
        return ""
    return str(action[2])


def runner_type_for_tool(runtime, tool_id: str) -> str:
    _ = runtime
    if find_pipette(tool_id) is not None:
        return "local"
    return infer_runner_type(tool_id)


def runner_type_for_approval_item(runtime, item: Optional[Dict[str, Any]]) -> str:
    payload = item if isinstance(item, dict) else {}
    declared = runner_type_for_tool(runtime, str(payload.get("tool_id", "") or ""))
    return "manual" if declared == "manual" or runner_preference(runtime) == "manual" else declared


def runner_preference(runtime) -> str:
    with runtime._lock:
        policy = runtime._load_engagement_policy_locked(persist_if_missing=True)
    return str((policy or {}).get("runner_preference", "") or "").strip().lower()


def build_command(
        runtime,
        template: str,
        host_ip: str,
        port: str,
        protocol: str,
        tool_id: str,
        service_name: str = "",
):
    project = runtime._require_active_project()
    running_folder = project.properties.runningFolder
    host_token = re.sub(r"[^\w.:-]", "_", str(host_ip or ""))  # an imported range such as 10.0.0.0/24 is one name
    outputfile = os.path.join(running_folder, f"{getTimestamp()}-{tool_id}-{host_token}-{port}")
    outputfile = os.path.normpath(outputfile).replace("\\", "/")

    command = str(template or "")
    normalized_tool = str(tool_id or "").strip().lower()
    scheduler_config = getattr(runtime, "scheduler_config", None)
    if scheduler_config is not None and hasattr(scheduler_config, "load"):
        scheduler_preferences = scheduler_config.load()
    else:
        scheduler_preferences = {}
    resolved_service_name = str(service_name or "").strip() or runtime._service_name_for_target(host_ip, port, protocol)
    if normalized_tool == "banner":
        command = AppSettings._ensure_banner_command(command)
    if normalized_tool == "nuclei-web":
        command = AppSettings._ensure_nuclei_auto_scan(command)
    elif "nuclei" in normalized_tool or "nuclei" in str(command).lower():
        command = AppSettings._ensure_nuclei_command(command, automatic_scan=False)
    if str(tool_id or "").strip().lower() == "web-content-discovery":
        command = AppSettings._ensure_web_content_discovery_command(command)
    if normalized_tool == "httpx":
        command = AppSettings._ensure_httpx_command(command)
    if normalized_tool == "nikto":
        command = AppSettings._ensure_nikto_command(command)
    if normalized_tool == "wpscan":
        command = AppSettings._ensure_wpscan_command(command)
    if "wapiti" in str(command).lower():
        normalized_tool = str(tool_id or "").strip().lower()
        scheme = "https" if "https-wapiti" in normalized_tool else "http"
        command = AppSettings._ensure_wapiti_command(command, scheme=scheme)
    command = AppSettings._canonicalize_web_target_placeholders(command)
    if "nmap" in str(command).lower():
        command = AppSettings._ensure_nmap_stats_every(command)
    hostname = runtime._hostname_for_ip(host_ip)
    command, target_host = apply_preferred_target_placeholders(
        command,
        hostname=hostname,
        ip=str(host_ip),
        port=str(port),
        output=outputfile,
        service_name=resolved_service_name,
        extra_placeholders=runtime._scheduler_command_placeholders(
            host_ip=str(host_ip),
            hostname=hostname,
            preferences=scheduler_preferences,
        ),
    )
    command = AppSettings._collapse_redundant_fallbacks(command)
    command = AppSettings._ensure_nmap_hostname_target_support(command, target_host)
    command = AppSettings._ensure_nmap_output_argument(command, outputfile)
    if "nmap" in command and str(protocol).lower() == "udp":
        command = command.replace("-sV", "-sVU")
    return command, outputfile


def start_tool_run_job(
        runtime,
        host_ip: str,
        port: str,
        protocol: str,
        tool_id: str,
        timeout: int = 300,
        parameters: Optional[Dict[str, Any]] = None,
        governed: bool = False,
) -> Dict[str, Any]:
    """Queue a tool run. `governed` runs (asked for by an agent) are checked against the policy again when the job
    starts: it may have been tightened, or the tool blocked, while the job waited."""
    resolved_host_ip = str(host_ip or "").strip()
    resolved_port = str(port or "").strip()
    resolved_protocol = str(protocol or "tcp").strip().lower() or "tcp"
    resolved_tool_id = str(tool_id or "").strip()
    if not resolved_host_ip or not resolved_port or not resolved_tool_id:
        raise ValueError("host_ip, port and tool_id are required.")
    require_safe_host(resolved_host_ip)
    require_safe_port(resolved_port)
    require_safe_protocol(resolved_protocol)
    pipette = find_pipette(resolved_tool_id)
    resolved_parameters = (
        pipette.validate_parameter_values(parameters)
        if pipette is not None
        else {}
    )

    payload = {
        "host_ip": resolved_host_ip,
        "port": resolved_port,
        "protocol": resolved_protocol,
        "tool_id": resolved_tool_id,
        "timeout": int(timeout),
    }
    if resolved_parameters:
        payload["parameters"] = dict(resolved_parameters)

    return runtime._start_job(
        "tool-run",
        lambda job_id: run_manual_tool(
            runtime,
            host_ip=resolved_host_ip,
            port=resolved_port,
            protocol=resolved_protocol,
            tool_id=resolved_tool_id,
            timeout=int(timeout),
            parameters=resolved_parameters,
            job_id=int(job_id or 0),
            governed=bool(governed),
        ),
        payload=payload,
    )


def _policy_view(decision) -> Dict[str, Any]:
    return {
        "state": decision.state,
        "risk_tags": list(decision.risk_tags),
        "reason": decision.reason,
        "risk_summary": decision.risk_summary,
        "safer_alternative": decision.safer_alternative,
        "family_policy_state": decision.family_policy_state,
    }


def evaluate_command_policy(runtime, command: str, *, tool_id: str = "", label: str = "") -> Dict[str, Any]:
    """The engagement policy's verdict on an arbitrary command line (for example nmap with caller-supplied args)."""
    with runtime._lock:
        risk_tags = classify_risk_tags(str(command or ""), tool_id=str(tool_id), label=str(label))
        decision = evaluate_policy_for_risk_tags(
            risk_tags, runtime._load_engagement_policy_locked(persist_if_missing=True),
        )
        return _manual_runner_verdict(runtime, _policy_view(decision), tool_id)


def _manual_runner_verdict(runtime, verdict: Dict[str, Any], tool_id: str) -> Dict[str, Any]:
    """Nothing an agent asks for starts by itself when a person is meant to run it: tools that are always run by
    hand (responder, ntlmrelayx) and, under runner_preference=manual, every tool."""
    if verdict["state"] == "allowed" and runner_type_for_tool(runtime, tool_id) == "manual":
        verdict["state"] = "approval_required"
        verdict["reason"] = f"{tool_id} is run by a person, not started by Legion"
    elif verdict["state"] == "allowed" and runner_preference(runtime) == "manual":
        verdict["state"] = "approval_required"
        verdict["reason"] = "runner_preference is manual: a person runs every tool in this engagement"
    return verdict


def evaluate_tool_run_policy(
        runtime,
        tool_id: str,
        protocol: str = "tcp",
        parameters: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """What the engagement policy says about running one catalog tool: allowed, approval_required or blocked.

    The same classification and policy engine the scheduler uses, applied to a single requested run, so a tool
    asked for directly (by an agent through MCP) cannot do what the scheduler would have had to ask about.
    """
    resolved_protocol = str(protocol or "tcp").strip().lower() or "tcp"
    with runtime._lock:
        runtime._require_active_project()
        settings = runtime._get_settings()
        action = runtime._find_port_action(settings, tool_id)
        if action is None:
            raise KeyError(f"Unknown tool id: {tool_id}")
        label = str(action[0])
        template = str(action[2])
        service_scope = runtime._split_csv(str(action[3] if len(action) > 3 else ""))
        declared_tags = []
        pipette = find_pipette(tool_id)
        if pipette is not None:
            template = pipette.command_template_for_values(pipette.validate_parameter_values(parameters))
            declared_tags = list(pipette.risk_tags)
        risk_tags = list(dict.fromkeys(declared_tags + classify_risk_tags(
            template, tool_id=str(tool_id), label=label, service_scope=service_scope,
        )))
        family_id = build_command_family_id(str(tool_id), resolved_protocol, template)
        family_state = runtime.scheduler_config.get_family_policy_state(family_id) if family_id else ""
        decision = evaluate_policy_for_risk_tags(
            risk_tags,
            runtime._load_engagement_policy_locked(persist_if_missing=True),
            family_policy_state=family_state,
        )
        verdict = _manual_runner_verdict(runtime, _policy_view(decision), tool_id)
    verdict.update({
        "tool_id": str(tool_id),
        "label": label,
        "command_template": template,
        "family_id": family_id,
    })
    return verdict


def queue_tool_run_approval(
        runtime,
        *,
        host_ip: str,
        port: str,
        protocol: str,
        verdict: Dict[str, Any],
        timeout: int = 0,
        requested_by: str = "mcp",
) -> int:
    """Queue a requested tool run as a pending approval; approving it runs it through the usual approval flow.

    Asking again for a run that is waiting, or approved and being run, returns the existing approval: a caller that
    retries (or re-asks to see whether it was approved) must not stack up copies that would each run the tool.
    """
    resolved_protocol = str(protocol or "tcp").strip().lower() or "tcp"
    with runtime._lock:
        project = runtime._require_active_project()
        ensure_scheduler_approval_table(project.database)
        for item in list_pending_approvals(project.database, limit=None, host_ip=str(host_ip)):
            status = str(item.get("status", "") or "").strip().lower()
            if status != "pending" and not (
                    # Without a live job nothing will ever run it (stopped, crashed, or approved for a person to
                    # run), and it is no longer listed for anyone to decide.
                    status in {"approved", "running"} and active_execution_job_for_approval(runtime, item) is not None
            ):
                continue
            if (
                    str(item.get("tool_id", "")) == str(verdict.get("tool_id", ""))
                    and str(item.get("port", "")) == str(port)
                    and (str(item.get("protocol", "") or "tcp").lower() == resolved_protocol)
                    and str(item.get("command_template", "")) == str(verdict.get("command_template", ""))
            ):
                return int(item.get("id", 0) or 0)
        return _insert_tool_run_approval(
            runtime, host_ip=str(host_ip), port=str(port), protocol=resolved_protocol, verdict=verdict,
            timeout=int(timeout or 0), requested_by=requested_by,
        )


def _insert_tool_run_approval(
        runtime, *, host_ip: str, port: str, protocol: str, verdict: Dict[str, Any], timeout: int, requested_by: str,
) -> int:
    resolved_protocol = protocol
    service_name = str(runtime._service_name_for_target(str(host_ip), str(port), resolved_protocol) or "")
    decision = ScheduledAction.from_legacy_fields(
        tool_id=str(verdict.get("tool_id", "")),
        label=str(verdict.get("label", "")),
        command_template=str(verdict.get("command_template", "")),
        protocol=resolved_protocol,
        score=100.0,
        rationale=f"Requested directly through {requested_by} (run_tool).",
        mode="manual",
        goal_profile="",
        family_id=str(verdict.get("family_id", "")),
        danger_categories=list(verdict.get("risk_tags", []) or []),
        requires_approval=True,
        target_ref={
            "host_ip": str(host_ip), "port": str(port), "service": service_name, "protocol": resolved_protocol,
        },
        policy_reason=str(verdict.get("reason", "")),
        risk_summary=str(verdict.get("risk_summary", "")),
        safer_alternative=str(verdict.get("safer_alternative", "")),
        family_policy_state=str(verdict.get("family_policy_state", "")),
    )
    return int(runtime._queue_scheduler_approval(
        decision, str(host_ip), str(port), resolved_protocol, service_name, str(verdict.get("command_template", "")),
        timeout=timeout,
    ))


def run_manual_tool(
        runtime,
        host_ip: str,
        port: str,
        protocol: str,
        tool_id: str,
        timeout: int,
        parameters: Optional[Dict[str, Any]] = None,
        job_id: int = 0,
        governed: bool = False,
):
    with runtime._lock:
        runtime._require_active_project()
        if governed:
            verdict = evaluate_tool_run_policy(runtime, tool_id, protocol, parameters)
            if verdict["state"] != "allowed":
                raise PermissionError(
                    f"Not run: the engagement policy no longer allows {tool_id} ({verdict['state']}: "
                    f"{verdict['reason']})."
                )
        settings = runtime._get_settings()
        action = runtime._find_port_action(settings, tool_id)
        if action is None:
            raise KeyError(f"Unknown tool id: {tool_id}")

        label = str(action[0])
        template = str(action[2])
        pipette = find_pipette(tool_id)
        if pipette is not None:
            template = pipette.command_template_for_values(parameters)
        command, outputfile = runtime._build_command(template, host_ip, port, protocol, tool_id)
        result = {
            "tool_id": tool_id,
            "label": label,
            "host_ip": host_ip,
            "port": str(port),
            "protocol": str(protocol),
            "command": command,
            "outputfile": outputfile,
        }
        if governed and runner_preference(runtime) == "container":
            command, reason = _container_command(runtime, command)
            if reason:
                return {**result, "executed": False, "reason": reason, "process_id": 0}
            result["command"] = command

    executed, reason, process_id = runtime._run_command_with_tracking(
        tool_name=tool_id,
        tab_title=f"{tool_id} ({port}/{protocol})",
        host_ip=host_ip,
        port=port,
        protocol=protocol,
        command=command,
        outputfile=outputfile,
        timeout=int(timeout),
        job_id=int(job_id or 0),
    )

    return {**result, "executed": bool(executed), "reason": reason, "process_id": process_id}


def _container_command(runtime, command: str):
    """(the command wrapped for the configured container, reason it cannot be), as the scheduler would run it."""
    config = runtime.scheduler_config
    if not config.is_feature_enabled("optional_runners"):
        return command, ""
    properties = runtime._require_active_project().properties
    return ContainerRunner(config.load().get("runners", {})).build_wrapped_command(
        command,
        mount_paths=[properties.runningFolder, properties.outputFolder],
        workdir=os.getcwd(),
    )
