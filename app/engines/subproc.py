"""Cancellable subprocess execution helper with process-group hard preemption (<0.2s)."""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from typing import Callable, Sequence

from app.harr import JobCancelledError


def kill_process_group(proc: subprocess.Popen) -> None:
    """Terminate the entire child process group immediately to prevent orphan ffmpeg/7z/xorriso."""
    if proc.poll() is not None:
        return
    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except ProcessLookupError:
        pass
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    try:
        proc.wait(timeout=3.0)
    except Exception:
        pass


_kill_process_group = kill_process_group


def run_cancellable_subproc(
    cmd: Sequence[str],
    *,
    timeout: float = 300.0,
    cancel_check: Callable[[], bool] | None = None,
    cwd: str | os.PathLike | None = None,
    text: bool = True,
    capture_output: bool = True,
    stdin_bytes: bytes | None = None,
    poll_interval: float = 0.15,
) -> subprocess.CompletedProcess:
    """Run an external command in its own process group, killing it within <=0.2s on cancel or timeout."""
    if cancel_check and cancel_check():
        raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")

    stdout_pipe = subprocess.PIPE if capture_output else subprocess.DEVNULL
    stderr_pipe = subprocess.PIPE if capture_output else subprocess.DEVNULL
    stdin_pipe = subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL

    proc = subprocess.Popen(
        list(cmd),
        stdin=stdin_pipe,
        stdout=stdout_pipe,
        stderr=stderr_pipe,
        cwd=str(cwd) if cwd is not None else None,
        start_new_session=True,
    )

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    threads: list[threading.Thread] = []

    def _drain(stream, sink: list[bytes]) -> None:
        try:
            while True:
                buf = stream.read(65536)
                if not buf:
                    break
                sink.append(buf)
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    if capture_output and proc.stdout is not None:
        t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
        t_out.start()
        threads.append(t_out)
    if capture_output and proc.stderr is not None:
        t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
        t_err.start()
        threads.append(t_err)

    if stdin_bytes is not None and proc.stdin is not None:
        def _feed() -> None:
            try:
                proc.stdin.write(stdin_bytes)
                proc.stdin.flush()
            except Exception:
                pass
            finally:
                try:
                    proc.stdin.close()
                except Exception:
                    pass

        t_in = threading.Thread(target=_feed, daemon=True)
        t_in.start()
        threads.append(t_in)

    deadline = time.monotonic() + max(1.0, float(timeout))
    try:
        while True:
            rc = proc.poll()
            if rc is not None:
                break
            if cancel_check and cancel_check():
                _kill_process_group(proc)
                try:
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
                raise JobCancelledError("사용자에 의해 작업이 즉시 중지되었습니다.")
            if time.monotonic() >= deadline:
                _kill_process_group(proc)
                try:
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
                raw_out = b"".join(out_chunks)
                raw_err = b"".join(err_chunks)
                raise subprocess.TimeoutExpired(
                    list(cmd),
                    timeout,
                    output=raw_out.decode("utf-8", errors="replace") if text else raw_out,
                    stderr=raw_err.decode("utf-8", errors="replace") if text else raw_err,
                )
            time.sleep(poll_interval)
    finally:
        if proc.poll() is None:
            _kill_process_group(proc)
            try:
                proc.wait(timeout=2.0)
            except Exception:
                pass
        for t in threads:
            t.join(timeout=1.5)

    raw_out = b"".join(out_chunks)
    raw_err = b"".join(err_chunks)
    out_val = raw_out.decode("utf-8", errors="replace") if text else raw_out
    err_val = raw_err.decode("utf-8", errors="replace") if text else raw_err
    return subprocess.CompletedProcess(list(cmd), proc.returncode, out_val, err_val)
