import contextlib
import copy
import json
import os
import tempfile
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from app.core.secret_store import SecretStore, SecretStoreError, build_secret_ref
from app.device_categories import normalize_custom_device_category_rules
from app.paths import ensure_legion_home, get_scheduler_config_path
from app.scheduler.policy_engine import VALID_FAMILY_POLICY_STATES
from app.scheduler.policy import (
    POLICY_FIELDS,
    VALID_ENGAGEMENT_PRESETS,
    legacy_goal_profile_from_policy,
    normalize_engagement_policy,
    preset_from_legacy_goal_profile,
)
from app.scheduler.runners import normalize_runner_settings

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

DEFAULT_FEATURE_FLAGS = {
    "graph_workspace": True,
    "credential_capture_panel": True,
    "optional_runners": True,
    "context_summary_enabled": True,
    "scheduler_prompt_profiles": True,
    "scheduler_web_followup_sidecar": False,
}
DEFAULT_DISABLED_TOOL_IDS = [
    "http-drupal-modules.nse",
    "http-vuln-zimbra-lfi.nse",
]
DEFAULT_TOOL_EXECUTION_PROFILES = {
    "nikto": {
        "quiet_long_running": True,
        "activity_timeout_seconds": 1800,
        "hard_timeout_seconds": 3600,
    },
    "dirsearch": {
        "quiet_long_running": True,
        "activity_timeout_seconds": 900,
        "hard_timeout_seconds": 2400,
    },
    "ffuf": {
        "quiet_long_running": True,
        "activity_timeout_seconds": 900,
        "hard_timeout_seconds": 1800,
    },
    "katana": {
        "quiet_long_running": True,
        "activity_timeout_seconds": 900,
        "hard_timeout_seconds": 1800,
    },
    "tshark-passive-capture": {
        "quiet_long_running": True,
        "activity_timeout_seconds": 9000,
        "hard_timeout_seconds": 7800,
    },
}
DEFAULT_INTEGRATIONS = {
    "grayhatwarfare": {
        "api_key": "",
    },
    "chaos": {
        "api_key": "",
    },
    "shodan": {
        "api_key": "",
    }
}
DEFAULT_DEVICE_CATEGORIES: List[Dict[str, Any]] = []


def _provider_secret_ref(provider_name: str) -> str:
    return build_secret_ref("scheduler", "providers", provider_name, "api_key")


def _integration_secret_ref(integration_name: str) -> str:
    return build_secret_ref("scheduler", "integrations", integration_name, "api_key")


def normalize_feature_flags(raw: Any) -> Dict[str, bool]:
    source = raw if isinstance(raw, dict) else {}
    flags = dict(DEFAULT_FEATURE_FLAGS)
    for key in tuple(flags.keys()):
        if key in source:
            flags[key] = bool(source.get(key))
    return flags


def normalize_disabled_tool_ids(raw: Any) -> List[str]:
    values = raw if isinstance(raw, list) else DEFAULT_DISABLED_TOOL_IDS
    normalized = []
    seen = set()
    for item in list(values or []):
        token = str(item or "").strip().lower()
        if not token or token in seen:
            continue
        seen.add(token)
        normalized.append(token)
    return normalized


def normalize_tool_execution_profiles(raw: Any) -> Dict[str, Dict[str, Any]]:
    source = raw if isinstance(raw, dict) else {}
    merged: Dict[str, Dict[str, Any]] = {
        str(tool_id): dict(profile)
        for tool_id, profile in DEFAULT_TOOL_EXECUTION_PROFILES.items()
        if isinstance(profile, dict)
    }
    for tool_id, profile in source.items():
        if not isinstance(profile, dict):
            continue
        token = str(tool_id or "").strip().lower()
        if not token:
            continue
        current = dict(merged.get(token, {}))
        current.update(profile)
        merged[token] = current

    normalized: Dict[str, Dict[str, Any]] = {}
    for tool_id, profile in merged.items():
        token = str(tool_id or "").strip().lower()
        if not token:
            continue
        quiet_long_running = bool(profile.get("quiet_long_running", False))
        try:
            activity_timeout = int(profile.get("activity_timeout_seconds", 0) or 0)
        except (TypeError, ValueError):
            activity_timeout = 0
        try:
            hard_timeout = int(profile.get("hard_timeout_seconds", 0) or 0)
        except (TypeError, ValueError):
            hard_timeout = 0

        if quiet_long_running:
            activity_timeout = max(30, min(activity_timeout or 1800, 86400))
        else:
            activity_timeout = 0
        hard_timeout = max(0, min(hard_timeout, 172800))

        normalized[token] = {
            "quiet_long_running": quiet_long_running,
            "activity_timeout_seconds": int(activity_timeout),
            "hard_timeout_seconds": int(hard_timeout),
        }
    return normalized


def normalize_integrations(raw: Any) -> Dict[str, Dict[str, str]]:
    source = raw if isinstance(raw, dict) else {}
    integrations: Dict[str, Dict[str, str]] = {
        str(name): dict(config)
        for name, config in DEFAULT_INTEGRATIONS.items()
        if isinstance(config, dict)
    }

    for integration_name, integration_cfg in source.items():
        token = str(integration_name or "").strip().lower()
        if not token:
            continue
        current = dict(integrations.get(token, {}))
        if isinstance(integration_cfg, dict):
            current.update(integration_cfg)
        integrations[token] = current

    normalized: Dict[str, Dict[str, str]] = {}
    for integration_name, integration_cfg in integrations.items():
        token = str(integration_name or "").strip().lower()
        if not token:
            continue
        cfg = integration_cfg if isinstance(integration_cfg, dict) else {}
        normalized[token] = {
            "api_key": str(cfg.get("api_key", "") or "").strip(),
            "api_key_secret_ref": str(cfg.get("api_key_secret_ref", "") or "").strip(),
            "api_key_env_var": str(cfg.get("api_key_env_var", "") or "").strip(),
        }
    return normalized


def normalize_device_categories(raw: Any) -> List[Dict[str, Any]]:
    return normalize_custom_device_category_rules(raw)


DEFAULT_SCHEDULER_CONFIG = {
    "mode": "deterministic",
    "goal_profile": "internal_asset_discovery",
    "engagement_policy": normalize_engagement_policy(
        {"preset": "internal_recon"},
        fallback_goal_profile="internal_asset_discovery",
    ).to_dict(),
    "provider": "none",
    "max_concurrency": 1,
    "max_host_concurrency": 1,
    "max_jobs": 200,
    "providers": {
        "lm_studio": {
            "enabled": False,
            "base_url": "http://127.0.0.1:1234/v1",
            "model": "",
            "api_key": "",
        },
        "openai": {
            "enabled": False,
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-4.1-mini",
            "api_key": "",
            "structured_outputs": False,
        },
        "claude": {
            "enabled": False,
            "base_url": "https://api.anthropic.com",
            "model": "",
            "api_key": "",
        },
    },
    "integrations": normalize_integrations(DEFAULT_INTEGRATIONS),
    "device_categories": normalize_device_categories(DEFAULT_DEVICE_CATEGORIES),
    "cloud_notice": (
        "Cloud AI mode may send host/service metadata to third-party providers."
    ),
    "feature_flags": normalize_feature_flags({}),
    "disabled_tool_ids": normalize_disabled_tool_ids(DEFAULT_DISABLED_TOOL_IDS),
    "tool_execution_profiles": normalize_tool_execution_profiles(DEFAULT_TOOL_EXECUTION_PROFILES),
    "dangerous_categories": [
        "exploit_execution",
        "credential_bruteforce",
        "network_flooding",
        "destructive_write_actions",
    ],
    "preapproved_command_families": [],
    "ai_feedback": {
        "enabled": True,
        "max_rounds_per_target": 5,
        "max_actions_per_round": 6,
        "recent_output_chars": 900,
        "reflection_enabled": True,
        "stall_rounds_without_progress": 2,
        "stall_repeat_selection_threshold": 2,
        "max_reflections_per_target": 1,
    },
    "runners": normalize_runner_settings({}),
    "project_report_delivery": {
        "provider_name": "",
        "endpoint": "",
        "method": "POST",
        "format": "json",
        "headers": {},
        "timeout_seconds": 30,
        "mtls": {
            "enabled": False,
            "client_cert_path": "",
            "client_key_path": "",
            "ca_cert_path": "",
        },
    },
}

VALID_MODES = {"deterministic", "ai"}
VALID_GOAL_PROFILES = {"internal_asset_discovery", "external_pentest"}


def read_device_categories_from_config_file(
        config_path: Optional[str] = None,
        *,
        strict: bool = False,
) -> List[Dict[str, Any]]:
    """Return the normalized device-category rules stored in the scheduler config file.

    A lightweight read for hot paths (target-state classification): unlike SchedulerConfigManager.load()
    it does not hydrate provider secrets, migrate plaintext keys, create directories or write the file.
    It applies the same normalization as SchedulerConfigManager for the "device_categories" key.

    A missing file yields the default rules. An unreadable or unparsable file also yields the defaults,
    unless ``strict`` is set: then the OSError/ValueError propagates so callers that cache the result can
    tell a transient read failure apart from a config without custom rules.
    """
    path = str(config_path or get_scheduler_config_path("scheduler-ai.json"))
    raw_rules: Any = DEFAULT_SCHEDULER_CONFIG.get("device_categories", [])
    try:
        with open(path, "r", encoding="utf-8") as handle:
            parsed = json.load(handle)
        if isinstance(parsed, dict):
            raw_rules = parsed.get("device_categories", raw_rules)
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        if strict:
            raise
    return normalize_device_categories(raw_rules)


def get_default_scheduler_config_path() -> str:
    ensure_legion_home()
    return get_scheduler_config_path("scheduler-ai.json")


class SchedulerConfigManager:
    def __init__(self, config_path: str = None, secret_store: SecretStore = None):
        self.config_path = config_path or get_default_scheduler_config_path()
        self.secret_store = secret_store or SecretStore()
        self._cache = None
        self._cache_signature = None  # identifies the file the cache was read from (or written to)
        self._write_lock = threading.RLock()
        self._write_depth = 0
        self._legacy_plaintext_secret_refs: Set[str] = set()
        self._legacy_plaintext_secret_values: Dict[str, str] = {}
        self._pending_secret_migration = False

    def _file_signature(self):
        try:
            info = os.stat(self.config_path)
        except OSError:
            return None
        return info.st_mtime_ns, info.st_size, info.st_ino

    @contextlib.contextmanager
    def _exclusive_update(self):
        """Hold off other writers (threads here, Legion processes sharing LEGION_HOME) for a read-modify-write.

        The web UI and an MCP server usually share one scheduler-ai.json. Without this, two updates at once would
        each start from the same file and the later one would drop the earlier one's change.
        """
        with self._write_lock:
            handle = -1
            self._write_depth += 1
            try:
                if fcntl is not None and self._write_depth == 1:
                    try:
                        # The directory, not the file: saving replaces the file, and a lock would go with it.
                        handle = os.open(os.path.dirname(os.path.abspath(self.config_path)), os.O_RDONLY)
                        fcntl.flock(handle, fcntl.LOCK_EX)
                    except OSError:  # no locking on this filesystem: still consistent within the process
                        pass
                yield
            finally:
                self._write_depth -= 1
                if handle >= 0:
                    os.close(handle)

    def load(self) -> Dict[str, Any]:
        """The current configuration, re-read whenever another process has changed the file."""
        signature = self._file_signature()
        if self._cache is not None and (signature is None or signature == self._cache_signature):
            return self._cache
        # One reload or save at a time: a thread that read the old file must not install it after another one saved.
        with self._write_lock:
            return self._reload()

    def _reload(self) -> Dict[str, Any]:
        signature = self._file_signature()
        if self._cache is not None and (signature is None or signature == self._cache_signature):
            return self._cache

        if signature is None:
            self.save(dict(DEFAULT_SCHEDULER_CONFIG))
            return self._cache

        try:
            with open(self.config_path, "r", encoding="utf-8") as handle:
                parsed = json.load(handle)
            if not isinstance(parsed, dict):
                raise ValueError("not a JSON object")
        except Exception:
            if self._cache is not None:
                # Edited into something unreadable while Legion runs: keep what is in force. Falling back to the
                # defaults here would lift every family a person has blocked.
                return self._cache
            parsed = dict(DEFAULT_SCHEDULER_CONFIG)

        normalized = self._normalize_config(parsed)
        hydrated = self._hydrate_config_secrets(normalized, allow_plaintext_fallback=True)
        self._cache = hydrated
        self._cache_signature = signature
        if self._pending_secret_migration:
            self._cache_signature = self._write_config_file(self._sanitize_config_for_disk(hydrated))
        return self._cache

    def save(self, config: Dict[str, Any]):
        with self._write_lock:
            normalized = self._normalize_config(config)
            hydrated = self._hydrate_config_secrets(normalized, allow_plaintext_fallback=False)
            # In force only once it is on disk: a change reported as failed must not apply until the next restart.
            signature = self._write_config_file(self._sanitize_config_for_disk(hydrated))
            self._cache, self._cache_signature = hydrated, signature

    def merge_preferences(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        current = self.load()
        merged = dict(current)
        for key, value in updates.items():
            if key == "goal_profile" and isinstance(updates.get("engagement_policy"), dict):
                continue  # the coarse legacy name of the policy sent along with it; the policy decides
            if key == "providers" and isinstance(value, dict):
                providers = dict(merged.get("providers", {}))
                for provider_name, provider_config in value.items():
                    existing_provider = dict(providers.get(provider_name, {}))
                    if isinstance(provider_config, dict):
                        existing_provider.update(provider_config)
                    providers[provider_name] = existing_provider
                merged["providers"] = providers
            elif key == "integrations" and isinstance(value, dict):
                integrations = normalize_integrations(merged.get("integrations", {}))
                for integration_name, integration_config in value.items():
                    token = str(integration_name or "").strip().lower()
                    if not token:
                        continue
                    existing_integration = dict(integrations.get(token, {}))
                    if isinstance(integration_config, dict):
                        existing_integration.update(integration_config)
                    integrations[token] = existing_integration
                merged["integrations"] = normalize_integrations(integrations)
            elif key == "device_categories":
                merged["device_categories"] = normalize_device_categories(value)
            elif key == "project_report_delivery" and isinstance(value, dict):
                delivery = dict(merged.get("project_report_delivery", {}))
                for delivery_key, delivery_value in value.items():
                    if delivery_key == "headers" and isinstance(delivery_value, dict):
                        headers = dict(delivery.get("headers", {}))
                        headers.update(delivery_value)
                        delivery["headers"] = headers
                    elif delivery_key == "mtls" and isinstance(delivery_value, dict):
                        mtls = dict(delivery.get("mtls", {}))
                        mtls.update(delivery_value)
                        delivery["mtls"] = mtls
                    else:
                        delivery[delivery_key] = delivery_value
                merged["project_report_delivery"] = delivery
            elif key == "feature_flags" and isinstance(value, dict):
                feature_flags = normalize_feature_flags(merged.get("feature_flags", {}))
                for flag_name, flag_value in value.items():
                    if flag_name not in DEFAULT_FEATURE_FLAGS:
                        continue
                    feature_flags[flag_name] = bool(flag_value)
                merged["feature_flags"] = feature_flags
            elif key == "tool_execution_profiles" and isinstance(value, dict):
                profiles = normalize_tool_execution_profiles(merged.get("tool_execution_profiles", {}))
                for tool_id, profile in value.items():
                    token = str(tool_id or "").strip().lower()
                    if not token or not isinstance(profile, dict):
                        continue
                    merged_profile = dict(profiles.get(token, {}))
                    merged_profile.update(profile)
                    profiles[token] = merged_profile
                merged["tool_execution_profiles"] = normalize_tool_execution_profiles(profiles)
            elif key == "engagement_policy" and isinstance(value, dict):
                policy = dict(merged.get("engagement_policy", {}))
                named_preset = str(value.get("preset", "") or "").strip().lower()
                if POLICY_FIELDS <= set(value) or (named_preset in VALID_ENGAGEMENT_PRESETS - {"custom"}):
                    # A complete policy, or a named standard preset, replaces what was there. Merging would keep
                    # earlier overrides in force under a preset that does not allow them.
                    policy = {}
                for policy_key, policy_value in value.items():
                    if policy_key == "custom_overrides" and isinstance(policy_value, dict):
                        overrides = dict(policy.get("custom_overrides", {}))
                        overrides.update(policy_value)
                        policy["custom_overrides"] = overrides
                    else:
                        policy[policy_key] = policy_value
                merged["engagement_policy"] = policy
            elif key == "runners" and isinstance(value, dict):
                runners = normalize_runner_settings(merged.get("runners", {}))
                for runner_name, runner_config in value.items():
                    if not isinstance(runner_config, dict):
                        continue
                    merged_runner = dict(runners.get(runner_name, {}))
                    merged_runner.update(runner_config)
                    runners[runner_name] = merged_runner
                merged["runners"] = runners
            elif key == "goal_profile":
                merged["goal_profile"] = value
                policy = dict(merged.get("engagement_policy", {}))
                current = normalize_engagement_policy(policy)
                if current.legacy_goal_profile != str(value or "").strip().lower():
                    merged["engagement_policy"] = {"preset": preset_from_legacy_goal_profile(str(value or ""))}
            else:
                merged[key] = value
        return self._normalize_config(merged)

    def secret_storage_status(self) -> Dict[str, Any]:
        status = dict(self.secret_store.describe())
        status["legacy_plaintext_secrets_present"] = bool(self._legacy_plaintext_secret_refs)
        return status

    def _write_config_file(self, config: Dict[str, Any]):
        """Replace the file and return its signature."""
        # Write atomically: readers (e.g. per-upsert device-category classification) must never see a
        # truncated or half-written file.
        config_dir = os.path.dirname(os.path.abspath(self.config_path)) or "."
        handle = tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=config_dir, prefix=".scheduler-ai.", suffix=".tmp", delete=False,
        )
        try:
            with handle:
                json.dump(config, handle, indent=2, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            # Taken from our own file before it is moved into place: a write by another process right after the
            # rename must still look like a change.
            info = os.stat(handle.name)
            os.replace(handle.name, self.config_path)
            return info.st_mtime_ns, info.st_size, info.st_ino
        except BaseException:
            try:
                os.unlink(handle.name)
            except OSError:
                pass
            raise

    def _hydrate_config_secrets(
            self,
            config: Dict[str, Any],
            *,
            allow_plaintext_fallback: bool,
    ) -> Dict[str, Any]:
        hydrated = dict(config)
        previous_legacy_secret_values = dict(self._legacy_plaintext_secret_values)
        self._legacy_plaintext_secret_refs = set()
        self._legacy_plaintext_secret_values = {}
        self._pending_secret_migration = False

        providers = {}
        for provider_name, provider_cfg in dict(hydrated.get("providers", {}) or {}).items():
            providers[provider_name] = self._hydrate_secret_entry(
                provider_cfg,
                secret_ref=str(provider_cfg.get("api_key_secret_ref", "") or _provider_secret_ref(provider_name)),
                default_env_var=SecretStore.provider_env_var(provider_name),
                allow_plaintext_fallback=allow_plaintext_fallback,
                previous_legacy_secret_values=previous_legacy_secret_values,
            )
        hydrated["providers"] = providers

        integrations = {}
        for integration_name, integration_cfg in dict(hydrated.get("integrations", {}) or {}).items():
            integrations[integration_name] = self._hydrate_secret_entry(
                integration_cfg,
                secret_ref=str(integration_cfg.get("api_key_secret_ref", "") or _integration_secret_ref(integration_name)),
                default_env_var=SecretStore.integration_env_var(integration_name),
                allow_plaintext_fallback=allow_plaintext_fallback,
                previous_legacy_secret_values=previous_legacy_secret_values,
            )
        hydrated["integrations"] = integrations
        return hydrated

    def _hydrate_secret_entry(
            self,
            entry: Any,
            *,
            secret_ref: str,
            default_env_var: str = "",
            allow_plaintext_fallback: bool,
            previous_legacy_secret_values: Dict[str, str],
    ) -> Dict[str, Any]:
        value = dict(entry or {}) if isinstance(entry, dict) else {}
        resolved_secret_ref = str(value.get("api_key_secret_ref", "") or secret_ref or "").strip()
        resolved_env_var = str(value.get("api_key_env_var", "") or default_env_var or "").strip()
        raw_secret = self._secret_to_store(value, resolved_env_var)

        if raw_secret.strip():
            if self.secret_store.write_available():
                try:
                    self.secret_store.set_secret(resolved_secret_ref, raw_secret)
                    self._pending_secret_migration = True
                except SecretStoreError:
                    if not allow_plaintext_fallback:
                        raise
                    self._legacy_plaintext_secret_refs.add(resolved_secret_ref)
                    self._legacy_plaintext_secret_values[resolved_secret_ref] = raw_secret
            else:
                legacy_value = str(previous_legacy_secret_values.get(resolved_secret_ref, "") or "")
                preserve_existing_legacy = bool(
                    resolved_secret_ref in previous_legacy_secret_values
                    and raw_secret == legacy_value
                )
                if not allow_plaintext_fallback and not preserve_existing_legacy:
                    raise SecretStoreError(
                        "Secure secret storage is unavailable. Configure a supported keyring backend or use environment variables."
                    )
                self._legacy_plaintext_secret_refs.add(resolved_secret_ref)
                self._legacy_plaintext_secret_values[resolved_secret_ref] = raw_secret
            value["api_key"] = raw_secret
        else:
            value["api_key"] = self.secret_store.get_secret(resolved_secret_ref, env_var=resolved_env_var)

        if resolved_secret_ref:
            value["api_key_secret_ref"] = resolved_secret_ref
        if resolved_env_var:
            value["api_key_env_var"] = resolved_env_var
        return value

    def _sanitize_config_for_disk(self, config: Dict[str, Any]) -> Dict[str, Any]:
        sanitized = dict(config)

        providers = {}
        for provider_name, provider_cfg in dict(sanitized.get("providers", {}) or {}).items():
            providers[provider_name] = self._sanitize_secret_entry(
                provider_cfg,
                secret_ref=str(provider_cfg.get("api_key_secret_ref", "") or _provider_secret_ref(provider_name)),
                default_env_var=SecretStore.provider_env_var(provider_name),
            )
        sanitized["providers"] = providers

        integrations = {}
        for integration_name, integration_cfg in dict(sanitized.get("integrations", {}) or {}).items():
            integrations[integration_name] = self._sanitize_secret_entry(
                integration_cfg,
                secret_ref=str(integration_cfg.get("api_key_secret_ref", "") or _integration_secret_ref(integration_name)),
                default_env_var=SecretStore.integration_env_var(integration_name),
            )
        sanitized["integrations"] = integrations
        return sanitized

    @staticmethod
    def _secret_to_store(entry: Dict[str, Any], env_var: str) -> str:
        """The entry's key, or '' when it is the one in the environment: that is read from there every time, and
        storing it would fail on a host without a keyring."""
        raw_secret = str(entry.get("api_key", "") or "")
        if env_var and raw_secret.strip() == str(os.environ.get(env_var, "") or "").strip():
            return ""
        return raw_secret

    def _sanitize_secret_entry(
            self,
            entry: Any,
            *,
            secret_ref: str,
            default_env_var: str = "",
    ) -> Dict[str, Any]:
        value = dict(entry or {}) if isinstance(entry, dict) else {}
        resolved_secret_ref = str(value.get("api_key_secret_ref", "") or secret_ref or "").strip()
        resolved_env_var = str(value.get("api_key_env_var", "") or default_env_var or "").strip()
        raw_secret = self._secret_to_store(value, resolved_env_var)

        if raw_secret.strip():
            if self.secret_store.write_available():
                self.secret_store.set_secret(resolved_secret_ref, raw_secret)
                self._legacy_plaintext_secret_refs.discard(resolved_secret_ref)
                value["api_key"] = ""
            elif resolved_secret_ref in self._legacy_plaintext_secret_refs:
                value["api_key"] = raw_secret
            else:
                raise SecretStoreError(
                    "Secure secret storage is unavailable. Configure a supported keyring backend or use environment variables."
                )
        else:
            value["api_key"] = ""

        if resolved_secret_ref:
            value["api_key_secret_ref"] = resolved_secret_ref
        if resolved_env_var:
            value["api_key_env_var"] = resolved_env_var
        return value

    def update_preferences(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        with self._exclusive_update():
            self.save(self.merge_preferences(updates))
        return self.load()

    def get_mode(self) -> str:
        return self.load().get("mode", "deterministic")

    def get_goal_profile(self) -> str:
        return self.load().get("goal_profile", "internal_asset_discovery")

    def get_engagement_policy(self) -> Dict[str, Any]:
        return dict(self.load().get("engagement_policy", {}))

    def get_feature_flags(self) -> Dict[str, bool]:
        return dict(self.load().get("feature_flags", {}))

    def get_device_categories(self) -> List[Dict[str, Any]]:
        return normalize_device_categories(self.load().get("device_categories", []))

    def is_feature_enabled(self, feature_name: str, default: bool = True) -> bool:
        feature_key = str(feature_name or "").strip()
        if not feature_key:
            return bool(default)
        flags = self.get_feature_flags()
        if feature_key not in DEFAULT_FEATURE_FLAGS:
            return bool(default)
        return bool(flags.get(feature_key, DEFAULT_FEATURE_FLAGS[feature_key]))

    def get_dangerous_categories(self) -> List[str]:
        values = self.load().get("dangerous_categories", [])
        return [str(item) for item in values if item]

    def get_disabled_tool_ids(self) -> List[str]:
        return normalize_disabled_tool_ids(self.load().get("disabled_tool_ids", []))

    def list_preapproved_families(self) -> List[Dict[str, Any]]:
        return [
            dict(item)
            for item in self.list_family_policies()
            if str(item.get("policy_state", "allowed")).strip().lower() == "allowed"
        ]

    def list_family_policies(self) -> List[Dict[str, Any]]:
        families = self.load().get("preapproved_command_families", [])
        return [dict(item) for item in families if isinstance(item, dict)]

    def is_family_preapproved(self, family_id: str) -> bool:
        return self.get_family_policy_state(family_id) == "allowed"

    def get_family_policy(self, family_id: str) -> Dict[str, Any]:
        family_key = str(family_id or "").strip()
        if not family_key:
            return {}
        for item in self.list_family_policies():
            if item.get("family_id") == family_key:
                return dict(item)
        return {}

    def get_family_policy_state(self, family_id: str) -> str:
        policy = self.get_family_policy(family_id)
        state = str(policy.get("policy_state", "") or "").strip().lower()
        if state not in VALID_FAMILY_POLICY_STATES:
            return ""
        return state

    def set_family_policy(
            self,
            family_id: str,
            metadata: Dict[str, Any],
            policy_state: str,
            *,
            reason: str = "",
    ) -> Dict[str, Any]:
        family_key = str(family_id or "").strip()
        normalized_state = str(policy_state or "").strip().lower()
        if not family_key or normalized_state not in VALID_FAMILY_POLICY_STATES:
            return self.load()

        entry = {
            "family_id": family_key,
            "approved_at": datetime.now(timezone.utc).isoformat(),
            "tool_id": str(metadata.get("tool_id", "")),
            "label": str(metadata.get("label", "")),
            "danger_categories": metadata.get("danger_categories", []),
            "approval_scope": str(metadata.get("approval_scope", "family")),
            "policy_state": normalized_state,
            "risk_tags": metadata.get("risk_tags", []),
            "reason": str(reason or metadata.get("reason", "")),
        }

        with self._exclusive_update():
            config = copy.deepcopy(self.load())  # load() returns the cache; a failed save must not leave it changed
            families = self.list_family_policies()
            for index, item in enumerate(families):
                if item.get("family_id") == family_key:
                    families[index] = {**item, **entry}
                    break
            else:
                families.append(entry)
            config["preapproved_command_families"] = families
            self.save(config)
        return self.load()

    def clear_family_policy(self, family_id: str) -> Dict[str, Any]:
        """Forget a family's pre-approval/suppression so its actions go back through the normal policy."""
        family_key = str(family_id or "").strip()
        if not family_key:
            return self.load()
        with self._exclusive_update():
            current = self.list_family_policies()
            families = [item for item in current if item.get("family_id") != family_key]
            if len(families) != len(current):
                config = copy.deepcopy(self.load())
                config["preapproved_command_families"] = families
                self.save(config)
        return self.load()

    def approve_family(self, family_id: str, metadata: Dict[str, Any]) -> Dict[str, Any]:
        return self.set_family_policy(family_id, metadata, "allowed")

    def require_family_approval(self, family_id: str, metadata: Dict[str, Any], *, reason: str = "") -> Dict[str, Any]:
        return self.set_family_policy(family_id, metadata, "approval_required", reason=reason)

    def suppress_family(self, family_id: str, metadata: Dict[str, Any], *, reason: str = "") -> Dict[str, Any]:
        return self.set_family_policy(family_id, metadata, "suppressed", reason=reason)

    def block_family(self, family_id: str, metadata: Dict[str, Any], *, reason: str = "") -> Dict[str, Any]:
        return self.set_family_policy(family_id, metadata, "blocked", reason=reason)

    @staticmethod
    def _normalize_config(raw: Dict[str, Any]) -> Dict[str, Any]:
        config = dict(DEFAULT_SCHEDULER_CONFIG)
        config.update({k: v for k, v in raw.items() if k in config})

        mode = str(config.get("mode", "deterministic")).strip().lower()
        if mode not in VALID_MODES:
            mode = "deterministic"
        config["mode"] = mode

        goal_profile = str(raw.get("goal_profile", config.get("goal_profile", "internal_asset_discovery"))).strip().lower()
        if goal_profile not in VALID_GOAL_PROFILES:
            goal_profile = "internal_asset_discovery"

        policy_input = raw.get("engagement_policy", config.get("engagement_policy", {}))
        normalized_policy = normalize_engagement_policy(
            policy_input,
            fallback_goal_profile=goal_profile,
        )
        config["engagement_policy"] = normalized_policy.to_dict()
        config["goal_profile"] = legacy_goal_profile_from_policy(
            normalized_policy.preset,
            scope=normalized_policy.scope,
            intent=normalized_policy.intent,
        )

        provider = str(config.get("provider", "none")).strip().lower()
        config["provider"] = provider

        try:
            max_concurrency = int(raw.get("max_concurrency", config.get("max_concurrency", 1)))
        except (TypeError, ValueError):
            max_concurrency = 1
        config["max_concurrency"] = max(1, min(max_concurrency, 16))

        try:
            max_host_concurrency = int(raw.get("max_host_concurrency", config.get("max_host_concurrency", 1)))
        except (TypeError, ValueError):
            max_host_concurrency = 1
        config["max_host_concurrency"] = max(1, min(max_host_concurrency, 8))

        try:
            max_jobs = int(raw.get("max_jobs", config.get("max_jobs", 200)))
        except (TypeError, ValueError):
            max_jobs = 200
        config["max_jobs"] = max(20, min(max_jobs, 2000))

        providers = dict(DEFAULT_SCHEDULER_CONFIG["providers"])
        user_providers = raw.get("providers", {}) if isinstance(raw, dict) else {}
        if isinstance(user_providers, dict):
            for provider_name, provider_cfg in user_providers.items():
                existing = dict(providers.get(provider_name, {}))
                if isinstance(provider_cfg, dict):
                    existing.update(provider_cfg)
                providers[provider_name] = existing

        openai_provider = providers.get("openai", {})
        if isinstance(openai_provider, dict):
            model_value = str(openai_provider.get("model", "")).strip()
            if not model_value:
                openai_provider["model"] = str(DEFAULT_SCHEDULER_CONFIG["providers"]["openai"]["model"])
            openai_provider["structured_outputs"] = bool(openai_provider.get("structured_outputs", False))
            providers["openai"] = openai_provider
        config["providers"] = providers
        config["integrations"] = normalize_integrations(raw.get("integrations", config.get("integrations", {})))
        config["device_categories"] = normalize_device_categories(raw.get("device_categories", config.get("device_categories", [])))
        config["feature_flags"] = normalize_feature_flags(raw.get("feature_flags", config.get("feature_flags", {})))
        config["runners"] = normalize_runner_settings(raw.get("runners", config.get("runners", {})))
        config["disabled_tool_ids"] = normalize_disabled_tool_ids(
            raw.get("disabled_tool_ids", config.get("disabled_tool_ids", DEFAULT_DISABLED_TOOL_IDS))
        )
        config["tool_execution_profiles"] = normalize_tool_execution_profiles(
            raw.get("tool_execution_profiles", config.get("tool_execution_profiles", DEFAULT_TOOL_EXECUTION_PROFILES))
        )

        dangerous_categories = raw.get("dangerous_categories", config["dangerous_categories"])
        if not isinstance(dangerous_categories, list):
            dangerous_categories = list(DEFAULT_SCHEDULER_CONFIG["dangerous_categories"])
        config["dangerous_categories"] = [str(item) for item in dangerous_categories if item]

        families = raw.get("preapproved_command_families", [])
        if not isinstance(families, list):
            families = []
        normalized_families = []
        for item in families:
            if not isinstance(item, dict):
                continue
            family_id = str(item.get("family_id", "")).strip()
            if not family_id:
                continue
            normalized_families.append({
                "family_id": family_id,
                "approved_at": str(item.get("approved_at", "")),
                "tool_id": str(item.get("tool_id", "")),
                "label": str(item.get("label", "")),
                "danger_categories": item.get("danger_categories", []),
                "approval_scope": str(item.get("approval_scope", "family")),
                "policy_state": (
                    str(item.get("policy_state", "allowed")).strip().lower()
                    if str(item.get("policy_state", "allowed")).strip().lower() in VALID_FAMILY_POLICY_STATES
                    else "allowed"
                ),
                "risk_tags": item.get("risk_tags", []),
                "reason": str(item.get("reason", "")),
            })
        config["preapproved_command_families"] = normalized_families

        feedback_defaults = dict(DEFAULT_SCHEDULER_CONFIG["ai_feedback"])
        feedback_raw = raw.get("ai_feedback", {})
        if isinstance(feedback_raw, dict):
            feedback_defaults.update(feedback_raw)

        feedback = {
            "enabled": bool(feedback_defaults.get("enabled", True)),
            "max_rounds_per_target": 4,
            "max_actions_per_round": 2,
            "recent_output_chars": 900,
            "reflection_enabled": bool(feedback_defaults.get("reflection_enabled", True)),
            "stall_rounds_without_progress": 2,
            "stall_repeat_selection_threshold": 2,
            "max_reflections_per_target": 1,
        }
        for key in (
                "max_rounds_per_target",
                "max_actions_per_round",
                "recent_output_chars",
                "stall_rounds_without_progress",
                "stall_repeat_selection_threshold",
                "max_reflections_per_target",
        ):
            try:
                feedback[key] = int(feedback_defaults.get(key, feedback[key]))
            except (TypeError, ValueError):
                continue
        feedback["max_rounds_per_target"] = max(1, min(int(feedback["max_rounds_per_target"]), 12))
        feedback["max_actions_per_round"] = max(1, min(int(feedback["max_actions_per_round"]), 8))
        feedback["recent_output_chars"] = max(320, min(int(feedback["recent_output_chars"]), 4000))
        feedback["stall_rounds_without_progress"] = max(1, min(int(feedback["stall_rounds_without_progress"]), 6))
        feedback["stall_repeat_selection_threshold"] = max(1, min(int(feedback["stall_repeat_selection_threshold"]), 8))
        feedback["max_reflections_per_target"] = max(0, min(int(feedback["max_reflections_per_target"]), 4))
        config["ai_feedback"] = feedback

        delivery_defaults = dict(DEFAULT_SCHEDULER_CONFIG["project_report_delivery"])
        delivery_raw = raw.get("project_report_delivery", {})
        if isinstance(delivery_raw, dict):
            delivery_defaults.update(delivery_raw)

        delivery_method = str(delivery_defaults.get("method", "POST")).strip().upper()
        if delivery_method not in {"POST", "PUT", "PATCH"}:
            delivery_method = "POST"

        delivery_format = str(delivery_defaults.get("format", "json")).strip().lower()
        if delivery_format in {"markdown"}:
            delivery_format = "md"
        if delivery_format not in {"json", "md"}:
            delivery_format = "json"

        headers_raw = delivery_defaults.get("headers", {})
        if isinstance(headers_raw, str):
            try:
                parsed_headers = json.loads(headers_raw)
            except Exception:
                parsed_headers = {}
            headers_raw = parsed_headers
        if not isinstance(headers_raw, dict):
            headers_raw = {}
        delivery_headers = {}
        for header_name, header_value in headers_raw.items():
            label = str(header_name or "").strip()
            if not label:
                continue
            delivery_headers[label] = str(header_value or "")

        try:
            timeout_seconds = int(delivery_defaults.get("timeout_seconds", 30))
        except (TypeError, ValueError):
            timeout_seconds = 30
        timeout_seconds = max(5, min(timeout_seconds, 300))

        mtls_defaults = dict(DEFAULT_SCHEDULER_CONFIG["project_report_delivery"]["mtls"])
        mtls_raw = delivery_defaults.get("mtls", {})
        if isinstance(mtls_raw, dict):
            mtls_defaults.update(mtls_raw)
        delivery_mtls = {
            "enabled": bool(mtls_defaults.get("enabled", False)),
            "client_cert_path": str(mtls_defaults.get("client_cert_path", "") or ""),
            "client_key_path": str(mtls_defaults.get("client_key_path", "") or ""),
            "ca_cert_path": str(mtls_defaults.get("ca_cert_path", "") or ""),
        }

        config["project_report_delivery"] = {
            "provider_name": str(delivery_defaults.get("provider_name", "") or ""),
            "endpoint": str(delivery_defaults.get("endpoint", "") or ""),
            "method": delivery_method,
            "format": delivery_format,
            "headers": delivery_headers,
            "timeout_seconds": int(timeout_seconds),
            "mtls": delivery_mtls,
        }
        return config
