from __future__ import annotations

import datetime
import os
import re
import shutil
from typing import Any, Dict, List

import psutil
from sqlalchemy import text as sql_text

from app.core.common import getTempFolder
from app.paths import get_legion_autosave_dir
from app.web import runtime_jobs as web_runtime_jobs
from app.web import runtime_processes as web_runtime_processes
from app.web import runtime_project_autosave as web_runtime_project_autosave
from app.web import runtime_project_bundle as web_runtime_project_bundle


def is_temp_project(runtime) -> bool:
    project = getattr(runtime.logic, "activeProject", None)
    if not project:
        return False
    return bool(getattr(project.properties, "isTemporary", False))


def require_active_project(runtime):
    project = getattr(runtime.logic, "activeProject", None)
    if project is None:
        raise RuntimeError("No active project is loaded.")
    return project


def project_metadata(runtime) -> Dict[str, Any]:
    project = getattr(runtime.logic, "activeProject", None)
    if not project:
        return {
            "name": "",
            "output_folder": "",
            "running_folder": "",
            "is_temporary": False,
            "autosave": {
                "interval_minutes": 0,
                "last_saved_at": runtime._autosave_last_saved_at,
                "last_path": runtime._autosave_last_path,
                "last_error": runtime._autosave_last_error,
                "last_job_id": runtime._autosave_last_job_id,
            },
        }

    props = project.properties
    interval_seconds = runtime._get_autosave_interval_seconds()
    return {
        "name": str(getattr(props, "projectName", "")),
        "output_folder": str(getattr(props, "outputFolder", "")),
        "running_folder": str(getattr(props, "runningFolder", "")),
        "is_temporary": bool(getattr(props, "isTemporary", False)),
        "autosave": {
            "interval_minutes": int(interval_seconds / 60) if interval_seconds > 0 else 0,
            "last_saved_at": runtime._autosave_last_saved_at,
            "last_path": runtime._autosave_last_path,
            "last_error": runtime._autosave_last_error,
            "last_job_id": runtime._autosave_last_job_id,
        },
    }


def get_project_details(runtime) -> Dict[str, Any]:
    with runtime._lock:
        metadata = project_metadata(runtime)
        metadata["is_temporary"] = is_temp_project(runtime)
        return metadata


def project_listing_row(path: str, *, source: str, current_path: str = "") -> Dict[str, Any]:
    normalized_path = os.path.abspath(os.path.expanduser(str(path or "").strip()))
    modified_at = ""
    modified_at_epoch = 0.0
    try:
        modified_at_epoch = float(os.path.getmtime(normalized_path))
        modified_at = datetime.datetime.fromtimestamp(
            modified_at_epoch,
            tz=datetime.timezone.utc,
        ).isoformat()
    except Exception:
        modified_at = ""
        modified_at_epoch = 0.0
    return {
        "name": os.path.basename(normalized_path),
        "path": normalized_path,
        "source": str(source or "filesystem"),
        "is_current": bool(current_path and normalized_path == current_path),
        "exists": os.path.isfile(normalized_path),
        "modified_at": modified_at,
        "modified_at_epoch": modified_at_epoch,
    }


def list_projects(runtime, limit: int = 500) -> List[Dict[str, Any]]:
    with runtime._lock:
        current_name = str(project_metadata(runtime).get("name", "") or "").strip()
        current_path = (
            os.path.abspath(os.path.expanduser(current_name))
            if current_name else ""
        )
    max_items = max(1, min(int(limit or 500), 5000))
    roots = (
        ("temp", getTempFolder()),
        ("autosave", get_legion_autosave_dir()),
    )
    rows: List[Dict[str, Any]] = []
    seen = set()
    for source_name, root in roots:
        if not root or not os.path.isdir(root):
            continue
        for dirpath, _dirnames, filenames in os.walk(root):
            for filename in list(filenames or []):
                if not str(filename or "").strip().lower().endswith(".legion"):
                    continue
                path = os.path.abspath(os.path.join(dirpath, filename))
                if path in seen:
                    continue
                seen.add(path)
                rows.append(project_listing_row(path, source=source_name, current_path=current_path))
    if current_path and os.path.isfile(current_path) and current_path not in seen:
        rows.append(project_listing_row(current_path, source="active", current_path=current_path))
    rows.sort(
        key=lambda item: (
            not bool(item.get("is_current", False)),
            -float(item.get("modified_at_epoch", 0.0) or 0.0),
            str(item.get("path", "") or "").lower(),
        )
    )
    return rows[:max_items]


def create_new_temporary_project(runtime) -> Dict[str, Any]:
    with runtime._lock:
        if runtime._save_in_progress:
            raise RuntimeError("Project save is in progress. Try again when it finishes.")
        active_jobs = count_running_scan_jobs(runtime, include_queued=True)
        if active_jobs > 0 or len(runtime._active_processes) > 0:
            raise RuntimeError(
                "Cannot create a new project while jobs/scans are active. "
                "Stop running jobs first."
            )
        close_active_project(runtime)
        runtime.logic.createNewTemporaryProject()
        runtime._ensure_scheduler_table()
        runtime._ensure_scheduler_approval_store()
        runtime._ensure_process_tables()
        return get_project_details(runtime)


def open_project(runtime, path: str) -> Dict[str, Any]:
    project_path = normalize_project_path(path)
    if not os.path.isfile(project_path):
        raise FileNotFoundError(f"Project file not found: {project_path}")

    with runtime._lock:
        if runtime._save_in_progress:
            raise RuntimeError("Project save is in progress. Try again when it finishes.")
        active_jobs = count_running_scan_jobs(runtime, include_queued=True)
        if active_jobs > 0 or len(runtime._active_processes) > 0:
            raise RuntimeError(
                "Cannot open a project while jobs/scans are active. "
                "Stop running jobs first."
            )
        previous_project = getattr(runtime.logic, "activeProject", None)
        if previous_project is not None and _current_project_path(runtime) == project_path:
            # Already open. Closing it as "the previous project" would delete a temporary one while it is in use.
            return get_project_details(runtime)
        opened_project = None
        try:
            project_manager = getattr(runtime.logic, "projectManager", None)
            if project_manager is not None and hasattr(project_manager, "openExistingProject"):
                opened_project = project_manager.openExistingProject(project_path, projectType="legion")
            else:
                runtime.logic.openExistingProject(project_path, projectType="legion")
                opened_project = getattr(runtime.logic, "activeProject", None)
            if opened_project is None:
                raise RuntimeError("Project could not be opened.")

            runtime.logic.activeProject = opened_project
            runtime._ensure_scheduler_table()
            runtime._ensure_scheduler_approval_store()
            runtime._ensure_process_tables()
            details = get_project_details(runtime)
        except Exception:
            runtime.logic.activeProject = previous_project
            if opened_project is not None and opened_project is not previous_project:
                close_project_instance(runtime, opened_project)
            raise

        if previous_project is not None and previous_project is not opened_project:
            close_project_instance(runtime, previous_project)
        return details


def start_save_project_as_job(runtime, path: str, replace: bool = True) -> Dict[str, Any]:
    project_path = normalize_project_path(path)
    return runtime._start_job(
        "project-save-as",
        lambda _job_id: save_project_as_impl(runtime, project_path, bool(replace)),
        payload={"path": project_path, "replace": bool(replace)},
        queue_front=True,
        exclusive=True,
    )


def save_project_as(runtime, path: str, replace: bool = True) -> Dict[str, Any]:
    project_path = normalize_project_path(path)
    return save_project_as_impl(runtime, project_path, bool(replace))


def save_project_as_impl(runtime, project_path: str, replace: bool = True) -> Dict[str, Any]:
    source_project = None
    with runtime._lock:
        if runtime._save_in_progress:
            raise RuntimeError("Project save is already in progress.")
        source_project = require_active_project(runtime)
        running_count = count_running_or_waiting_processes(source_project)
        active_subprocess_count = len(runtime._active_processes)
        active_jobs = count_running_scan_jobs(runtime, include_queued=False, scan_jobs_only=True)
        if running_count > 0 or active_subprocess_count > 0 or active_jobs > 0:
            raise RuntimeError(
                "Cannot save while scans/tools are still active "
                f"(process-table={running_count}, subprocesses={active_subprocess_count}, jobs={active_jobs}). "
                "Wait for completion or stop active scans first."
            )
        runtime._save_in_progress = True

    try:
        saved_project = runtime.logic.projectManager.saveProjectAs(
            source_project,
            project_path,
            replace=1 if replace else 0,
            projectType="legion",
        )
        if not saved_project:
            if not replace:
                raise RuntimeError(
                    f"Project file already exists: {project_path}. Enable replace to overwrite it."
                )
            raise RuntimeError("Save operation did not complete.")

        with runtime._lock:
            runtime.logic.activeProject = saved_project
            # Artifacts of earlier runs are still served from the old running folder; it goes when this project
            # is closed.
            old_running_folder = str(getattr(source_project.properties, "runningFolder", "") or "")
            if old_running_folder and old_running_folder != str(getattr(saved_project.properties, "runningFolder", "") or ""):
                runtime._retired_running_folders = [
                    *(getattr(runtime, "_retired_running_folders", None) or []), old_running_folder,
                ]
            # Requests use the new project from here on. Release the source database now if no other job is
            # running; otherwise job types outside the scan guard above (screenshot refresh, capture sessions, ...)
            # may still hold the old project's repositories, so it is retired and released once jobs go idle
            # (runtime_jobs.handle_job_change).
            source_database = getattr(source_project, "database", None)
            if source_database is not None and source_database is not getattr(saved_project, "database", None):
                if count_other_running_jobs(runtime, exclude_types={"project-save-as"}) == 0:
                    try:
                        source_database.dispose()
                    except Exception:
                        pass
                else:
                    runtime.logic.retireDatabase(source_database)
                    # A job that finished between the count above and the retire ran its idle check before
                    # the database was retired; re-check now so it is not left until some later job ends.
                    web_runtime_jobs._dispose_retired_databases_if_idle(runtime)
            runtime._ensure_scheduler_table()
            runtime._ensure_scheduler_approval_store()
            runtime._ensure_process_tables()
            details = get_project_details(runtime)
        return {"project": details}
    finally:
        with runtime._lock:
            runtime._save_in_progress = False


def count_other_running_jobs(runtime, *, exclude_types=frozenset()) -> int:
    count = 0
    for job in list(runtime.jobs.list_jobs(limit=200) or []):
        if str(job.get("status", "") or "").strip().lower() != "running":
            continue
        if str(job.get("type", "") or "").strip() in exclude_types:
            continue
        count += 1
    return count


SCAN_JOB_TYPES = frozenset({
    "nmap-scan",
    "import-nmap-xml",
    "scheduler-run",
    "scheduler-approval-execute",
    "scheduler-dig-deeper",
    "tool-run",
    "import-targets",
    "process-retry",
})


def count_running_scan_jobs(runtime, include_queued: bool = True, *, scan_jobs_only: bool = False) -> int:
    """Jobs that must finish before the active project may be swapped out.

    Every job type works against the active project (screenshot refreshes, httpx bootstraps, captures, restores,
    tool installs included), so by default all of them count; only the autosave, which copies the project, is
    exempt. scan_jobs_only restricts the count to SCAN_JOB_TYPES (Save As keeps the old database alive for the
    other jobs, so it only has to wait for the scan-type ones).
    """
    exempt_types = {"project-autosave", "project-save-as"}
    jobs = runtime.jobs.list_jobs(limit=200)
    count = 0
    for job in jobs:
        status = str(job.get("status", "") or "").strip().lower()
        valid_statuses = {"running"}
        if include_queued:
            valid_statuses.add("queued")
        if status not in valid_statuses:
            continue
        job_type = str(job.get("type", "") or "").strip()
        if scan_jobs_only:
            if job_type in SCAN_JOB_TYPES:
                count += 1
        elif job_type not in exempt_types:
            count += 1
    return count


def count_running_or_waiting_processes(project) -> int:
    return web_runtime_processes.count_running_or_waiting_processes(project)


def close_active_project(runtime):
    project = getattr(runtime.logic, "activeProject", None)
    if not project:
        return
    close_project_instance(runtime, project)
    runtime.logic.activeProject = None


def temporary_project_has_content(project) -> bool:
    """Whether a temporary project holds anything worth keeping: hosts, tool runs, requests, scan history."""
    session = project.database.session()
    try:
        for table in ("hostObj", "process", "scheduler_pending_approval", "scheduler_scan_submission"):
            try:
                if session.execute(sql_text(f'SELECT 1 FROM "{table}" LIMIT 1')).first() is not None:
                    return True
            except Exception:
                session.rollback()  # some tables only exist once they were needed
    finally:
        session.close()
    return False


def close_project_instance(runtime, project) -> None:
    """Close a project that is being replaced by another one.

    A temporary project is deleted when it closes, but not while it holds results nobody saved: that one stays in
    the project list. The running folder goes either way; files tools left there move to the output folder of a
    project that is kept, because for some tools they are the only copy of the result.
    """
    keep_files = False
    try:
        keep_files = bool(project.properties.isTemporary) and temporary_project_has_content(project)
    except Exception:
        pass
    if keep_files:
        try:
            project.properties = project.properties._replace(isTemporary=False)
        except Exception:
            return
    folders = _take_retired_running_folders(runtime)
    try:
        if not project.properties.isTemporary:
            keep_tool_files(project, [*folders, str(project.properties.runningFolder or "")])
    except Exception:
        folders = []  # not moved: leave them where they are
    for folder in folders:
        shutil.rmtree(folder, ignore_errors=True)
    try:
        db = getattr(project, "database", None)
        if db and hasattr(db, "dispose"):
            db.dispose()
    except Exception:
        pass

    try:
        runtime.logic.projectManager.closeProject(project)
    except Exception:
        pass


def keep_tool_files(project, running_folders: List[str]) -> None:
    """Move what is left in the running folders to the project's output folder, under the name it reopens with."""
    properties = project.properties
    project_file = str(properties.projectName or "")
    output_folder = str(properties.outputFolder or "")
    expected = f"{os.path.splitext(project_file)[0]}-tool-output"  # where opening the file will look
    if output_folder and output_folder != expected and os.path.isdir(output_folder) and not os.path.exists(expected):
        # A temporary project's folder has a random name of its own, so reopening it would not find it.
        shutil.move(output_folder, expected)
        project.properties = properties._replace(outputFolder=expected)
        output_folder = expected
        for wordlist in (properties.usernamesWordList, properties.passwordWordList):
            wordlist.filename = os.path.join(expected, os.path.basename(str(wordlist.filename)))
    if not output_folder:
        return
    known = {name for _path, _folders, names in os.walk(output_folder) for name in names}
    target = os.path.join(output_folder, "tool-files")
    for folder in running_folders:
        for path, _folders, names in os.walk(folder):
            for name in names:
                if name not in known:  # imported nmap reports are copied there when they are imported
                    os.makedirs(target, exist_ok=True)
                    shutil.move(os.path.join(path, name), os.path.join(target, name))
                    known.add(name)


def is_open_elsewhere(project_path: str) -> bool:
    """Whether another process of this user has the project file open (best effort: only as far as the OS tells)."""
    target = os.path.realpath(str(project_path or ""))
    for process in psutil.process_iter():
        if process.pid == os.getpid():
            continue
        try:
            if any(os.path.realpath(item.path) == target for item in process.open_files()):
                return True
        except (psutil.Error, OSError):
            continue
    return False


def _take_retired_running_folders(runtime) -> List[str]:
    folders = list(getattr(runtime, "_retired_running_folders", None) or [])
    runtime._retired_running_folders = []
    return folders


def _current_project_path(runtime) -> str:
    name = str(project_metadata(runtime).get("name", "") or "").strip()
    return os.path.abspath(os.path.expanduser(name)) if name else ""


def _project_tool_output_dir(project_path: str) -> str:
    stem = project_path[:-len(".legion")] if project_path.lower().endswith(".legion") else project_path
    return f"{stem}-tool-output"


def _require_managed_project_file(runtime, path: str) -> str:
    """A saved .legion file that exists and is not the open project (which is busy and renamed through Save As)."""
    project_path = normalize_project_path(path)
    if not os.path.isfile(project_path):
        raise FileNotFoundError(f"Project file not found: {project_path}")
    with runtime._lock:
        current = _current_project_path(runtime)
    if current and os.path.realpath(current) == os.path.realpath(project_path):
        raise RuntimeError("That project is open right now. Use Save As to rename it, or open another project first.")
    return project_path


def rename_project(runtime, path: str, new_name: str) -> Dict[str, Any]:
    """Rename a saved project file (and its tool-output folder) in place; the folder it lives in does not change."""
    project_path = _require_managed_project_file(runtime, path)
    candidate = os.path.basename(str(new_name or "").strip())
    if not candidate or candidate != str(new_name or "").strip():
        raise ValueError("new_name must be a file name without directories.")
    if not re.fullmatch(r"[A-Za-z0-9._ -]+", candidate):
        raise ValueError("new_name may only contain letters, digits, spaces, dots, dashes and underscores.")
    if not candidate.lower().endswith(".legion"):
        candidate = f"{candidate}.legion"
    target_path = os.path.join(os.path.dirname(project_path), candidate)
    if os.path.realpath(target_path) == os.path.realpath(project_path):
        return project_listing_row(project_path, source="renamed")
    if os.path.exists(target_path):
        raise FileExistsError(f"A project named {candidate} already exists in that folder.")
    old_output = _project_tool_output_dir(project_path)
    new_output = _project_tool_output_dir(target_path)
    if os.path.isdir(old_output) and os.path.exists(new_output):
        raise FileExistsError(
            f"{os.path.basename(new_output)} already exists next to the project; remove or rename it first so the "
            "project's screenshots and wordlists can move with it."
        )
    os.replace(project_path, target_path)
    if os.path.isdir(old_output):
        try:
            os.replace(old_output, new_output)
        except OSError:
            shutil.move(old_output, new_output)
    return {**project_listing_row(target_path, source="renamed"), "previous_path": project_path}


def delete_project(runtime, path: str) -> Dict[str, Any]:
    """Delete a saved project file and its tool-output folder (screenshots, wordlists, tool logs)."""
    project_path = _require_managed_project_file(runtime, path)
    removed = [project_path]
    os.remove(project_path)
    output_dir = _project_tool_output_dir(project_path)
    if os.path.isdir(output_dir):
        shutil.rmtree(output_dir, ignore_errors=True)
        removed.append(output_dir)
    return {"deleted": True, "path": project_path, "removed": removed}


def normalize_project_path(path: str) -> str:
    candidate = str(path or "").strip()
    if not candidate:
        raise ValueError("Project path is required.")
    normalized = os.path.abspath(os.path.expanduser(candidate))
    if not normalized.lower().endswith(".legion"):
        normalized = f"{normalized}.legion"
    return normalized


build_project_bundle_zip = web_runtime_project_bundle.build_project_bundle_zip
start_restore_project_zip_job = web_runtime_project_bundle.start_restore_project_zip_job
restore_project_bundle_zip = web_runtime_project_bundle.restore_project_bundle_zip
restore_project_bundle_zip_job = web_runtime_project_bundle.restore_project_bundle_zip_job
restore_project_bundle_zip_impl = web_runtime_project_bundle.restore_project_bundle_zip_impl
normalize_restore_compare_path = web_runtime_project_bundle.normalize_restore_compare_path
looks_like_absolute_path = web_runtime_project_bundle.looks_like_absolute_path
path_tail = web_runtime_project_bundle.path_tail
build_restore_root_mappings = web_runtime_project_bundle.build_restore_root_mappings
build_restore_text_replacements = web_runtime_project_bundle.build_restore_text_replacements
replace_restore_roots_in_text = web_runtime_project_bundle.replace_restore_roots_in_text
build_restore_basename_index = web_runtime_project_bundle.build_restore_basename_index
match_rebased_candidate = web_runtime_project_bundle.match_rebased_candidate
rebase_restored_file_reference = web_runtime_project_bundle.rebase_restored_file_reference
rewrite_restored_json_value = web_runtime_project_bundle.rewrite_restored_json_value
sqlite_table_columns = web_runtime_project_bundle.sqlite_table_columns
rewrite_restored_json_text = web_runtime_project_bundle.rewrite_restored_json_text
rewrite_sqlite_table_rows = web_runtime_project_bundle.rewrite_sqlite_table_rows
rebase_restored_project_paths = web_runtime_project_bundle.rebase_restored_project_paths
attach_restored_running_folder_locked = web_runtime_project_bundle.attach_restored_running_folder_locked
zip_add_file_if_exists = web_runtime_project_bundle.zip_add_file_if_exists
zip_add_dir_if_exists = web_runtime_project_bundle.zip_add_dir_if_exists
bundle_prefix = web_runtime_project_bundle.bundle_prefix
safe_bundle_filename = web_runtime_project_bundle.safe_bundle_filename
safe_bundle_relative_path = web_runtime_project_bundle.safe_bundle_relative_path
read_bundle_manifest = web_runtime_project_bundle.read_bundle_manifest
locate_bundle_session_member = web_runtime_project_bundle.locate_bundle_session_member
extract_zip_member_to_file = web_runtime_project_bundle.extract_zip_member_to_file
extract_zip_prefix_to_dir = web_runtime_project_bundle.extract_zip_prefix_to_dir
normalize_existing_file = web_runtime_project_bundle.normalize_existing_file

has_running_autosave_job = web_runtime_project_autosave.has_running_autosave_job
get_autosave_interval_seconds = web_runtime_project_autosave.get_autosave_interval_seconds
resolve_autosave_target_path = web_runtime_project_autosave.resolve_autosave_target_path
run_project_autosave = web_runtime_project_autosave.run_project_autosave
maybe_schedule_autosave_locked = web_runtime_project_autosave.maybe_schedule_autosave_locked
