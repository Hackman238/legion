from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.scheduler.policy import (
    VALID_ENGAGEMENT_PRESETS,
    ensure_scheduler_engagement_policy_table,
    get_project_engagement_policy,
    limit_engagement_policy,
    normalize_engagement_policy,
    upsert_project_engagement_policy,
)
from app.scheduler.policy_engine import policy_loosenings
from app.timing import getTimestamp


def merge_engagement_policy_payload(
        current_policy: Optional[Dict[str, Any]],
        updates: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    merged = dict(current_policy or {})
    incoming = dict(updates or {}) if isinstance(updates, dict) else {}
    named_preset = str(incoming.get("preset", "") or "").strip().lower()
    if named_preset in VALID_ENGAGEMENT_PRESETS and named_preset != "custom":
        # Choosing a standard preset means that preset: start from its defaults and apply only what came with
        # this update. Merging over the current policy kept earlier overrides (credential attacks allowed,
        # approvals off) under the name of a preset that does not allow them.
        return incoming
    if isinstance(merged.get("custom_overrides"), dict) and isinstance(incoming.get("custom_overrides"), dict):
        custom_overrides = dict(merged.get("custom_overrides", {}))
        custom_overrides.update(incoming.get("custom_overrides", {}))
        incoming["custom_overrides"] = custom_overrides
    merged.update(incoming)
    return merged


def load_engagement_policy_locked(
        runtime,
        *,
        persist_if_missing: bool = True,
        as_stored: bool = False,
) -> Dict[str, Any]:
    """The active project's policy.

    In a session that may not loosen the policy (an MCP server without operator mode sets
    `runtime.policy_limited_to_default`), a project that allows more than the default policy is held to the default:
    otherwise opening some older pentest project would be the way around the policy. `as_stored` reads past that.
    """
    config = runtime.scheduler_config.load()
    fallback_policy = normalize_engagement_policy(
        config.get("engagement_policy", {}),
        fallback_goal_profile=str(config.get("goal_profile", "internal_asset_discovery") or "internal_asset_discovery"),
    )
    project = getattr(runtime.logic, "activeProject", None)
    if not project:
        return fallback_policy.to_dict()

    ensure_scheduler_engagement_policy_table(project.database)
    stored = get_project_engagement_policy(project.database)
    if stored is None:
        payload = fallback_policy.to_dict()
        if persist_if_missing:
            upsert_project_engagement_policy(
                project.database,
                payload,
                updated_at=getTimestamp(True),
            )
        return payload

    normalized = normalize_engagement_policy(
        stored,
        fallback_goal_profile=fallback_policy.legacy_goal_profile,
    )
    if getattr(runtime, "policy_limited_to_default", False) is True and not as_stored:
        limited = limit_engagement_policy(normalized, fallback_policy)
        payload = limited.to_dict()
        if limited != normalized:
            payload["limited_by_default_policy"] = policy_loosenings(limited, normalized)
        return payload
    return normalized.to_dict()


def get_engagement_policy(runtime) -> Dict[str, Any]:
    with runtime._lock:
        return load_engagement_policy_locked(runtime, persist_if_missing=True)


class PolicyLooseningError(PermissionError):
    """The change would allow something the current policy blocks or holds for approval."""

    def __init__(self, loosened: List[str]):
        super().__init__("This change would loosen the engagement policy (" + "; ".join(loosened) + ").")
        self.loosened = list(loosened)


def set_engagement_policy(
        runtime,
        updates: Optional[Dict[str, Any]] = None,
        *,
        tighten_only: bool = False,
) -> Dict[str, Any]:
    """Change the active project's policy and the default new projects start from.

    `tighten_only` is for a caller that may not loosen the policy: anything that would is refused with
    PolicyLooseningError, and only the project is written. The default is a separate policy that may be stricter
    than this project's, so copying the project's onto it could loosen every project created later.
    """
    with runtime._lock:
        current = load_engagement_policy_locked(runtime, persist_if_missing=True, as_stored=True)
        merged = merge_engagement_policy_payload(current, updates)
        normalized_policy = normalize_engagement_policy(
            merged,
            fallback_goal_profile=str(current.get("legacy_goal_profile", current.get("goal_profile", "internal_asset_discovery")) or "internal_asset_discovery"),
        )
        if tighten_only:
            loosened = policy_loosenings(current, normalized_policy)
            if loosened:
                raise PolicyLooseningError(loosened)
        else:
            runtime.scheduler_config.update_preferences({"engagement_policy": normalized_policy.to_dict()})
        project = getattr(runtime.logic, "activeProject", None)
        if project:
            ensure_scheduler_engagement_policy_table(project.database)
            upsert_project_engagement_policy(
                project.database,
                normalized_policy.to_dict(),
                updated_at=getTimestamp(True),
            )
        return load_engagement_policy_locked(runtime, persist_if_missing=False)
