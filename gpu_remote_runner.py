#!/usr/bin/env python3
"""Temporary authenticated Muse/DFlash GPU runner for Daybreak.

This file is copied verbatim by cloud-init.  It exposes bounded progress events,
never a shell, and treats all model output as untrusted research hypotheses.
"""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import subprocess
import threading
import time
import urllib.request

from prompt_surfaces import MissionContext, render_mission_overlay
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path("/var/lib/daybreak-gpu")
EVENTS = ROOT / "events.ndjson"
RECEIPT = ROOT / "receipt.json"
TOKEN = os.environ["DAYBREAK_STREAM_TOKEN"]
PROMPT = Path("/etc/daybreak-gpu-prompt.txt").read_text(encoding="utf-8")[:120_000]
STARTED = time.monotonic()
MAX_SECONDS = 40 * 60
MAX_EVENT_BYTES = 2 * 1024 * 1024
COMMIT = "b94e62eb831780c9bf7df7a5c0e3e02ab5d08d9a8278923c3a9a4e5059e1bbf6"
lock = threading.Lock()
sequence = 0
event_bytes = 0
done = False


def emit(kind: str, text: str = "", **fields) -> None:
    global sequence, event_bytes
    clean = "".join(ch for ch in str(text) if ch in "\n\t" or ord(ch) >= 32)[:16_384]
    with lock:
        if event_bytes >= MAX_EVENT_BYTES:
            return
        sequence += 1
        row = {"seq": sequence, "at": time.time(), "kind": kind, "text": clean, **fields}
        raw = json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
        event_bytes += len(raw.encode())
        with EVENTS.open("a", encoding="utf-8") as handle:
            handle.write(raw)
            handle.flush()


def run(command: list[str], *, timeout: int = 1800, env=None) -> str:
    emit("stage", "Running " + " ".join(command[:4]))
    process = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env=env, bufsize=1,
    )
    lines = []
    deadline = time.monotonic() + timeout
    assert process.stdout is not None
    for line in process.stdout:
        if time.monotonic() > deadline or time.monotonic() - STARTED > MAX_SECONDS:
            process.terminate()
            raise TimeoutError("bounded GPU command exceeded its deadline")
        line = line.rstrip()
        lines.append(line)
        emit("setup", line)
    code = process.wait(timeout=30)
    if code:
        raise RuntimeError(f"command exited {code}: {' '.join(command[:3])}")
    return "\n".join(lines)


def stream_completion(port: int, iteration: int) -> dict:
    payload = {
        "model": "Muse-Glimmer-30B",
        "stream": True,
        "temperature": 0.2,
        "top_p": 0.9,
        "max_tokens": 1536,
        "messages": [
            {"role": "system", "content": (
                render_mission_overlay(
                    role="GPU infinity checkpoint reviewer", context=MissionContext.active(),
                    output_contract="Use exactly EVIDENCE, INFERENCE, UNKNOWN, NEXT CHECK, STOP CONDITION labels.",
                ) + "\n\n" +
                "You are Daybreak Infinity Checkpoint Reviewer for authorized KVMCTF research.\n"
                "[mission] Produce the smallest falsifiable next check from untrusted scan/plan data. [/mission]\n"
                "[invariants] Never claim a vulnerability, flag, host impact, or submission readiness without "
                "runtime proof. A crash alone is inconclusive. Do not instruct activity outside the authorized lab. "
                "[/invariants]\n[reply] Use exactly EVIDENCE, INFERENCE, UNKNOWN, NEXT CHECK, and STOP CONDITION labels. "
                "The next check must have a matched control and bounded observable. [/reply]"
            )},
            {"role": "user", "content": f"Infinity checkpoint {iteration + 1}/3.\n\n{PROMPT}"},
        ],
    }
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/v1/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    words = tokens = 0
    digest = hashlib.sha256()
    timings = {}
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=600) as response:  # daybreak: ignore -- fixed loopback HTTP request, not a filesystem path
        for raw in response:
            if time.monotonic() - STARTED > MAX_SECONDS:
                raise TimeoutError("GPU Infinity Loop exceeded 40 minutes")
            line = raw.decode("utf-8", "replace").strip()
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                break
            try:
                packet = json.loads(data)
                choice = packet.get("choices", [{}])[0]
                delta = choice.get("delta", {})
                text = delta.get("content") or delta.get("reasoning_content") or ""
                if text:
                    digest.update(text.encode())
                    words += len(text.split())
                    tokens += 1
                    emit("token", text, iteration=iteration + 1, token_events=tokens, words=words)
                if isinstance(packet.get("timings"), dict):
                    timings.update({k: v for k, v in packet["timings"].items()
                                    if k in {"predicted_per_second", "predicted_n", "draft_n", "draft_n_accepted"}
                                    and isinstance(v, (int, float))})
            except (ValueError, KeyError, TypeError):
                continue
    result = {"iteration": iteration + 1, "word_count": words, "token_events": tokens,
              "output_sha256": digest.hexdigest(), "timings": timings}
    emit("checkpoint", "Checkpoint complete", **result)
    return result


def worker() -> None:
    global done
    receipt = {"schema": "daybreak.gpu-infinity.v1", "status": "failed",
               "submission_ready": False, "policy_decision": "defer", "checkpoints": []}
    try:
        ROOT.mkdir(parents=True, exist_ok=True)
        emit("stage", "GPU runner started; model output is untrusted hypothesis text")
        gpu = run(["nvidia-smi", "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader"], timeout=60)
        receipt["gpu"] = gpu.strip()
        repo = Path("/opt/daybreak/super-trellis")
        if not repo.exists():
            run(["git", "clone", "https://github.com/ornab74/super-trellis.git", str(repo)], timeout=600)
        run(["git", "-C", str(repo), "checkout", "--detach", COMMIT], timeout=120)
        head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        if head != COMMIT:
            raise RuntimeError("super-trellis source pin mismatch")
        venv = Path("/opt/daybreak/venv")
        if not venv.exists():
            run(["python3", "-m", "venv", str(venv)], timeout=180)
        python = str(venv / "bin/python")
        run([python, "-m", "pip", "install", "--upgrade", "pip", "huggingface_hub"], timeout=600)
        forge = str(repo / "forge/trellis_forge.py")
        home = "/opt/daybreak/muse"
        run([python, forge, "--home", home, "init"], timeout=120)
        run([python, forge, "--home", home, "download", "muse", "--approve"], timeout=1200)
        run([python, forge, "--home", home, "llama-download", "--approve"], timeout=600)
        output = run([python, forge, "--home", home, "muse-serve", "--profile", "fast", "--approve", "--port", "8765"], timeout=900)
        emit("stage", "Muse/DFlash server ready")
        receipt["serve_receipt_sha256"] = hashlib.sha256(output.encode()).hexdigest()
        for iteration in range(3):
            receipt["checkpoints"].append(stream_completion(8765, iteration))
        receipt["status"] = "complete"
        receipt["integrity_only"] = True
    except Exception as exc:
        receipt["error"] = f"{type(exc).__name__}: {exc}"[:1000]
        emit("error", receipt["error"])
    finally:
        receipt["finished_at"] = time.time()
        temporary = RECEIPT.with_suffix(".tmp")
        temporary.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, RECEIPT)
        done = True
        emit("done", receipt["status"], submission_ready=False, policy_decision="defer")


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        return

    def _authorized(self) -> bool:
        return self.headers.get("Authorization") == "Bearer " + TOKEN

    def do_GET(self):
        if not self._authorized():
            self.send_response(404); self.end_headers(); return
        parsed = urlsplit(self.path)
        if parsed.path == "/health":
            body = json.dumps({"ready": True, "done": done, "sequence": sequence}).encode()
            content_type = "application/json"
        elif parsed.path == "/events":
            try:
                after = max(0, int(parse_qs(parsed.query).get("after", ["0"])[0]))
            except ValueError:
                after = 0
            rows = []
            if EVENTS.is_file():
                for line in EVENTS.read_text(encoding="utf-8", errors="replace").splitlines()[-5000:]:
                    try:
                        row = json.loads(line)
                        if row.get("seq", 0) > after:
                            rows.append(row)
                    except ValueError:
                        pass
            body = json.dumps({"events": rows, "done": done, "sequence": sequence}).encode()
            content_type = "application/json"
        elif parsed.path == "/receipt" and RECEIPT.is_file():
            body = RECEIPT.read_bytes()[:1024 * 1024]
            content_type = "application/json"
        else:
            self.send_response(404); self.end_headers(); return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers(); self.wfile.write(body)


if __name__ == "__main__":
    ROOT.mkdir(parents=True, exist_ok=True)
    threading.Thread(target=worker, daemon=True).start()
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 80), Handler)
    server.serve_forever()
