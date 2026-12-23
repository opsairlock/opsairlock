"""Sandboxed background job runner and poller for OpsAirlock v0.6.2.

Enforces:
- Single-level flat job directory `/tmp/opsairlock-jobs-<os_user>` (0700, owned by os_user)
- Directory verification via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` + `fstat` UID/mode check
- Kernel-level `fcntl.flock` liveness tracking so OOM / SIGKILL never permanently locks slots
- Hard concurrency cap (max 2 running jobs per os_user)
- Hard 5 MB log cap with explicit truncation marker
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

JOB_ID_RE = re.compile(r"^job_[0-9a-f]{12}$")
JOB_MAX_CONCURRENT = 2
JOB_LOG_MAX_BYTES = 5 * 1024 * 1024  # 5 MB
JOB_TRUNCATION_MARKER = b"\n[TRUNCATED: 5MB limit reached]\n"
JOB_TAIL_MAX_CHARS = 16000


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso(ts: str) -> datetime:
    raw = str(ts or "").strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    return datetime.fromisoformat(raw)


def jobs_dir_for_user(os_user: str, base_dir: str = "/tmp") -> str:
    safe = re.sub(r"[^a-zA-Z0-9._-]", "", str(os_user or "").strip())
    return os.path.join(base_dir, f"opsairlock-jobs-{safe}")


def open_verified_jobs_dir(dir_path: str, create: bool = True) -> int:
    """Open flat jobs dir with O_DIRECTORY|O_NOFOLLOW and verify UID + 0700 mode.

    Raises PermissionError/OSError on symlink squatting, wrong owner, or unsafe permissions.
    """
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(dir_path, flags)
    except FileNotFoundError:
        if not create:
            raise
        try:
            os.mkdir(dir_path, 0o700)
        except FileExistsError:
            pass
        fd = os.open(dir_path, flags)

    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise PermissionError(f"Sandbox jobs path is not a directory: {dir_path}")
        if st.st_uid != os.getuid():
            raise PermissionError(f"Sandbox jobs dir owned by uid {st.st_uid}, expected {os.getuid()}")
        if (st.st_mode & 0o777) != 0o700:
            raise PermissionError(f"Sandbox jobs dir mode {oct(st.st_mode & 0o777)}, expected 0o700")
        return fd
    except Exception:
        os.close(fd)
        raise


def _atomic_write_json_in_dir(dir_fd: int, filename: str, payload: Dict[str, Any]) -> None:
    tmp_name = f".tmp_{secrets.token_hex(6)}"
    data = json.dumps(payload).encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    wfd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
    try:
        os.write(wfd, data)
        os.fsync(wfd)
    finally:
        os.close(wfd)
    os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)


def _read_json_in_dir(dir_fd: int, filename: str) -> Optional[Dict[str, Any]]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        rfd = os.open(filename, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    try:
        with os.fdopen(rfd, "rb") as f:
            return json.loads(f.read().decode("utf-8"))
    except Exception:
        return None


def _is_lock_held_in_dir(dir_fd: int, lock_name: str) -> bool:
    """Return True if another live process currently holds LOCK_EX on lock_name."""
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        lfd = os.open(lock_name, flags, 0o600, dir_fd=dir_fd)
    except OSError:
        return False
    try:
        try:
            fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                return True
            return False
        # We acquired the lock -> no live holder exists; release immediately.
        try:
            fcntl.flock(lfd, fcntl.LOCK_UN)
        except OSError:
            pass
        return False
    finally:
        os.close(lfd)


def _reconcile_job_meta(dir_fd: int, job_id: str) -> Optional[Dict[str, Any]]:
    """Read job metadata and reconcile OOM/SIGKILL deaths via kernel flock."""
    meta_name = f"{job_id}.meta.json"
    meta = _read_json_in_dir(dir_fd, meta_name)
    if not isinstance(meta, dict):
        return None
    if str(meta.get("status", "")).lower() != "exited":
        lock_name = f"{job_id}.lock"
        if not _is_lock_held_in_dir(dir_fd, lock_name):
            # Re-read meta once in case process exited cleanly right before lock release
            meta2 = _read_json_in_dir(dir_fd, meta_name)
            if isinstance(meta2, dict) and str(meta2.get("status", "")).lower() == "exited":
                return meta2
            meta["status"] = "exited"
            meta["exit_code"] = 137
            meta["ended_at"] = meta.get("ended_at") or _utc_now_iso()
            try:
                _atomic_write_json_in_dir(dir_fd, meta_name, meta)
            except OSError:
                pass
    return meta


def count_running_jobs(dir_fd: int, dir_path: str) -> int:
    running = 0
    for entry in os.listdir(dir_path):
        if not entry.endswith(".meta.json"):
            continue
        jid = entry[:-10]
        if not JOB_ID_RE.fullmatch(jid):
            continue
        meta = _reconcile_job_meta(dir_fd, jid)
        if isinstance(meta, dict) and str(meta.get("status", "")).lower() == "running":
            running += 1
    return running


def _run_wrapper(
    dir_path: str,
    job_id: str,
    actor: str,
    effective_timeout_sec: int,
    command: str,
    log_max_bytes: int = JOB_LOG_MAX_BYTES,
) -> int:
    """Detached job wrapper executed inside os_user UID boundary."""
    dir_fd = open_verified_jobs_dir(dir_path, create=True)
    lock_name = f"{job_id}.lock"
    log_name = f"{job_id}.log"
    meta_name = f"{job_id}.meta.json"
    lock_fd = os.open(lock_name, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dir_fd)
    fcntl.flock(lock_fd, fcntl.LOCK_EX)

    started_at = _utc_now_iso()
    log_truncated = False
    exit_code = 1
    try:
        _atomic_write_json_in_dir(
            dir_fd,
            meta_name,
            {
                "job_id": job_id,
                "actor": actor,
                "status": "running",
                "exit_code": None,
                "started_at": started_at,
                "ended_at": None,
                "log_truncated": False,
                "pid": os.getpid(),
            },
        )
        log_fd = os.open(
            log_name,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
            0o600,
            dir_fd=dir_fd,
        )
        try:
            wrapper_script = f'exec timeout -k 5 {int(effective_timeout_sec)} /bin/bash --noprofile --norc -c "$1"'
            proc = subprocess.Popen(
                ["/bin/bash", "--noprofile", "--norc", "-c", wrapper_script, "--", command],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            written = 0
            assert proc.stdout is not None
            while True:
                chunk = proc.stdout.read(8192)
                if not chunk:
                    break
                if not log_truncated:
                    remaining = log_max_bytes - written
                    if remaining <= 0:
                        os.write(log_fd, JOB_TRUNCATION_MARKER)
                        log_truncated = True
                    elif len(chunk) > remaining:
                        os.write(log_fd, chunk[:remaining])
                        written += remaining
                        os.write(log_fd, JOB_TRUNCATION_MARKER)
                        log_truncated = True
                    else:
                        os.write(log_fd, chunk)
                        written += len(chunk)
            proc.wait()
            exit_code = int(proc.returncode if proc.returncode is not None else 1)
        finally:
            os.close(log_fd)
    finally:
        try:
            _atomic_write_json_in_dir(
                dir_fd,
                meta_name,
                {
                    "job_id": job_id,
                    "actor": actor,
                    "status": "exited",
                    "exit_code": exit_code,
                    "started_at": started_at,
                    "ended_at": _utc_now_iso(),
                    "log_truncated": log_truncated,
                    "pid": os.getpid(),
                },
            )
        except OSError:
            pass
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lock_fd)
        os.close(dir_fd)
    return exit_code


def start_local_job(
    os_user: str,
    actor: str,
    command: str,
    effective_timeout_sec: int,
    base_dir: str = "/tmp",
    log_max_bytes: int = JOB_LOG_MAX_BYTES,
) -> Dict[str, Any]:
    """Verify sandbox dir, enforce concurrency <= 2, and spawn detached job wrapper."""
    dir_path = jobs_dir_for_user(os_user, base_dir=base_dir)
    try:
        dir_fd = open_verified_jobs_dir(dir_path, create=True)
    except OSError as exc:
        return {
            "exit_code": 126,
            "error_code": "SANDBOX_DIR_INVALID",
            "stderr": f"Job sandbox directory validation failed: {exc}",
        }
    try:
        running = count_running_jobs(dir_fd, dir_path)
        if running >= JOB_MAX_CONCURRENT:
            return {
                "exit_code": 126,
                "error_code": "JOB_LIMIT_EXCEEDED",
                "stderr": f"Max concurrent jobs ({JOB_MAX_CONCURRENT}) reached for {actor}.",
            }
        job_id = f"job_{secrets.token_hex(6)}"
        # Pre-write initial running meta and lock synchronously via detached child startup wait
        _atomic_write_json_in_dir(
            dir_fd,
            f"{job_id}.meta.json",
            {
                "job_id": job_id,
                "actor": actor,
                "status": "running",
                "exit_code": None,
                "started_at": _utc_now_iso(),
                "ended_at": None,
                "log_truncated": False,
            },
        )
    finally:
        os.close(dir_fd)

    subprocess.Popen(
        [
            sys.executable,
            "-m",
            "opsairlock.jobs",
            "wrapper",
            "--dir",
            dir_path,
            "--job-id",
            job_id,
            "--actor",
            actor,
            "--timeout",
            str(int(effective_timeout_sec)),
            "--log-max-bytes",
            str(int(log_max_bytes)),
            "--command",
            command,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )
    # Give wrapper up to 1.0s to acquire flock so an immediate subsequent start_job/poll_job sees the live lock
    deadline = time.monotonic() + 1.0
    try:
        chk_fd = open_verified_jobs_dir(dir_path, create=False)
        try:
            while time.monotonic() < deadline:
                if _is_lock_held_in_dir(chk_fd, f"{job_id}.lock"):
                    break
                m = _read_json_in_dir(chk_fd, f"{job_id}.meta.json")
                if isinstance(m, dict) and str(m.get("status", "")).lower() == "exited":
                    break
                time.sleep(0.02)
        finally:
            os.close(chk_fd)
    except OSError:
        pass

    return {
        "exit_code": 0,
        "job_id": job_id,
        "status": "running",
        "effective_timeout_sec": int(effective_timeout_sec),
    }


def poll_local_job(
    os_user: str,
    actor: str,
    job_id: str,
    tail_lines: int = 50,
    base_dir: str = "/tmp",
) -> Dict[str, Any]:
    """Inspect a job inside os_user's flat sandbox dir and return tail output."""
    if not JOB_ID_RE.fullmatch(str(job_id or "").strip()):
        return {
            "exit_code": 2,
            "error_code": "INVALID_JOB_ID",
            "stderr": f"Invalid job_id format: {job_id!r}",
        }
    tail_n = max(1, min(int(tail_lines or 50), 200))
    dir_path = jobs_dir_for_user(os_user, base_dir=base_dir)
    try:
        dir_fd = open_verified_jobs_dir(dir_path, create=False)
    except FileNotFoundError:
        return {
            "exit_code": 2,
            "error_code": "JOB_NOT_FOUND",
            "stderr": f"Job '{job_id}' not found.",
        }
    except OSError as exc:
        return {
            "exit_code": 126,
            "error_code": "SANDBOX_DIR_INVALID",
            "stderr": f"Job sandbox directory validation failed: {exc}",
        }

    try:
        meta = _reconcile_job_meta(dir_fd, job_id)
        if not isinstance(meta, dict) or str(meta.get("actor", "")) != actor:
            return {
                "exit_code": 2,
                "error_code": "JOB_NOT_FOUND",
                "stderr": f"Job '{job_id}' not found.",
            }

        tail_output = ""
        try:
            lfd = os.open(f"{job_id}.log", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dir_fd)
            try:
                with os.fdopen(lfd, "rb") as lf:
                    raw = lf.read()
                text = raw.decode("utf-8", errors="replace")
                lines = text.splitlines()
                tail_output = "\n".join(lines[-tail_n:])
                if len(tail_output) > JOB_TAIL_MAX_CHARS:
                    tail_output = tail_output[-JOB_TAIL_MAX_CHARS:]
            except Exception:
                tail_output = ""
        except FileNotFoundError:
            tail_output = ""

        elapsed_sec = 0
        try:
            t_start = _parse_iso(str(meta.get("started_at", "")))
            t_end = _parse_iso(str(meta["ended_at"])) if meta.get("ended_at") else datetime.now(timezone.utc)
            elapsed_sec = max(0, int((t_end - t_start).total_seconds()))
        except Exception:
            elapsed_sec = 0

        return {
            "job_id": job_id,
            "status": str(meta.get("status", "exited")),
            "exit_code": meta.get("exit_code"),
            "elapsed_sec": elapsed_sec,
            "tail_output": tail_output,
            "log_truncated": bool(meta.get("log_truncated", False)),
            "log_path": f"{dir_path}/{job_id}.log",
        }
    finally:
        os.close(dir_fd)


def cleanup_jobs_dir(os_user: str, base_dir: str = "/tmp") -> None:
    """Best-effort removal of flat job directory on revoke."""
    dir_path = jobs_dir_for_user(os_user, base_dir=base_dir)
    shutil.rmtree(dir_path, ignore_errors=True)


def _cli(argv: Optional[list] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="opsairlock.jobs")
    sub = parser.add_subparsers(dest="mode", required=True)

    p_start = sub.add_parser("start")
    p_start.add_argument("--os-user", required=True)
    p_start.add_argument("--actor", required=True)
    p_start.add_argument("--timeout", type=int, required=True)
    p_start.add_argument("--command", required=True)
    p_start.add_argument("--base-dir", default="/tmp")

    p_poll = sub.add_parser("poll")
    p_poll.add_argument("--os-user", required=True)
    p_poll.add_argument("--actor", required=True)
    p_poll.add_argument("--job-id", required=True)
    p_poll.add_argument("--tail-lines", type=int, default=50)
    p_poll.add_argument("--base-dir", default="/tmp")

    p_wrap = sub.add_parser("wrapper")
    p_wrap.add_argument("--dir", required=True)
    p_wrap.add_argument("--job-id", required=True)
    p_wrap.add_argument("--actor", required=True)
    p_wrap.add_argument("--timeout", type=int, required=True)
    p_wrap.add_argument("--log-max-bytes", type=int, default=JOB_LOG_MAX_BYTES)
    p_wrap.add_argument("--command", required=True)

    ns = parser.parse_args(argv)
    if ns.mode == "wrapper":
        return _run_wrapper(
            dir_path=ns.dir,
            job_id=ns.job_id,
            actor=ns.actor,
            effective_timeout_sec=ns.timeout,
            command=ns.command,
            log_max_bytes=ns.log_max_bytes,
        )
    if ns.mode == "start":
        res = start_local_job(
            os_user=ns.os_user,
            actor=ns.actor,
            command=ns.command,
            effective_timeout_sec=ns.timeout,
            base_dir=ns.base_dir,
        )
        print(json.dumps(res))
        return 0 if res.get("exit_code", 0) == 0 else 1
    if ns.mode == "poll":
        res = poll_local_job(
            os_user=ns.os_user,
            actor=ns.actor,
            job_id=ns.job_id,
            tail_lines=ns.tail_lines,
            base_dir=ns.base_dir,
        )
        print(json.dumps(res))
        return 0 if "error_code" not in res else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(_cli())
