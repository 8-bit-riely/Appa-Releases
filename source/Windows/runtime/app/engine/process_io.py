"""Bound process-pipe memory while the worker is still producing output."""
from __future__ import annotations

import os
import subprocess
import threading
import time


class OutputLimitError(ValueError):
    pass


def communicate_bounded(process, data, *, timeout, output_limit=5 * 1024 * 1024, error_limit=64 * 1024, terminate=None):
    if len(data) > 512 * 1024:
        raise ValueError("The worker packet exceeds its input budget")
    terminate = terminate or (lambda process: process.kill())
    overflow, finished = threading.Event(), [threading.Event(), threading.Event(), threading.Event()]
    chunks = [[], []]

    def read(pipe, index, maximum):
        total = 0
        try:
            while True:
                chunk = os.read(pipe.fileno(), min(65536, maximum + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > maximum:
                    overflow.set()
                    break
                chunks[index].append(chunk)
        except (OSError, ValueError):
            pass
        finally:
            finished[index].set()

    def write():
        try:
            process.stdin.write(data)
            process.stdin.close()
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            finished[2].set()

    threads = [threading.Thread(target=read, args=(process.stdout, 0, output_limit), daemon=True),
               threading.Thread(target=read, args=(process.stderr, 1, error_limit), daemon=True),
               threading.Thread(target=write, daemon=True)]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + timeout
    failure = None
    while True:
        if overflow.is_set():
            failure = OutputLimitError("The worker exceeded its output budget")
            break
        if process.poll() is not None and all(event.is_set() for event in finished):
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            failure = subprocess.TimeoutExpired(process.args, timeout)
            break
        overflow.wait(min(.025, remaining))
    if failure:
        terminate(process)
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        terminate(process)
    for thread in threads:
        thread.join(timeout=.5)
    for pipe in (process.stdin, process.stdout, process.stderr):
        try:
            pipe.close()
        except OSError:
            pass
    if failure:
        raise failure
    return b"".join(chunks[0]), b"".join(chunks[1])
