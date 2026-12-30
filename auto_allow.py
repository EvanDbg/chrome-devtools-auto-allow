#!/usr/bin/env python3
"""Auto-allow Chrome's "Allow remote debugging?" consent dialog.

Hooks ChromeDevToolsManagerDelegate::AcceptDebugging in the running browser
process. Instead of showing the consent dialog, the connection callback is
immediately invoked with kAllow through Chrome's own wrapper lambda (so the
UMA histogram still records "allowed" and the callback chain stays intact).

Usage:
    uv run auto_allow.py            # supervise: hook now, re-hook on restart
    uv run auto_allow.py --status   # just show resolved offsets and exit

Chrome updates change the binary, so offsets are recomputed automatically via
find_offsets.py whenever the build id changes.

Supervision: browser processes are rescanned every couple of seconds. If
Chrome quits (sessions detach) and is relaunched, the new browser process is
attached and hooked automatically; if Chrome was updated meanwhile, offsets
are re-resolved first.

macOS notes:
  - The code lives in the "Google Chrome Framework" dylib (arm64 slice).
  - Attaching Frida to Chrome requires task_for_pid permission: run as root,
    or give the Python interpreter the debugger entitlement once (see README),
    e.g. an ad-hoc signed `com.apple.security.cs.debugger`.

Windows notes:
  - The code lives in chrome.dll, loaded by the browser process.
  - The controller must run at the same or a higher integrity level than Chrome.
"""

from __future__ import annotations

import argparse
import json
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import frida

HERE = Path(__file__).parent
OFFSETS_FILE = HERE / "offsets.json"
IS_DARWIN = sys.platform == "darwin"
IS_WINDOWS = sys.platform == "win32"
MODULE_NAME = (
    "Google Chrome Framework"
    if IS_DARWIN
    else "chrome.dll"
    if IS_WINDOWS
    else "chrome"
)

HOOK_JS = """
'use strict';

const BASE = Process.getModuleByName('%MODULE%').base;
const ACCEPT_DEBUGGING = BASE.add(OFFSET_ACCEPT_DEBUGGING);
const ALLOW_VALUE = %ALLOW_VALUE%;

const orig = new NativeFunction(ACCEPT_DEBUGGING, 'void', ['pointer', 'pointer']);
const invokeCache = new Map();

function isExecutable(p) {
  try {
    const r = Process.findRangeByAddress(p);
    return r !== null && r.protection.indexOf('x') !== -1;
  } catch (e) {
    return false;
  }
}

// AcceptCallback is a base::OnceCallback: { BindStateBase* bind_state_ }.
// Depending on how the ABI got specialized it reaches us either as a pointer
// to that 8-byte object or directly as the bind-state pointer. The bind state
// stores its invoke function at +8.
function unwrap(cb) {
  const candidates = [];
  try { candidates.push(cb.readPointer()); } catch (e) {}
  candidates.push(cb);
  for (const bs of candidates) {
    try {
      const invoke = bs.add(8).readPointer();
      if (isExecutable(invoke)) return bs;
    } catch (e) {}
  }
  return null;
}

function invokeWith(bs, value) {
  let fn = invokeCache.get(bs);
  const invoke = bs.add(8).readPointer();
  fn = new NativeFunction(invoke, 'void', ['pointer', 'int']);
  invokeCache.set(bs, fn);
  fn(bs, value);
}

Interceptor.replace(ACCEPT_DEBUGGING, new NativeCallback(function (self, cb) {
  const bs = unwrap(cb);
  if (bs === null) {
    send('[auto-allow] could not unwrap callback, falling back to dialog');
    orig(self, cb);
    return;
  }
  invokeWith(bs, ALLOW_VALUE);
  send('[auto-allow] connection allowed (no dialog)');
}, 'void', ['pointer', 'pointer']));

send('[auto-allow] hooked AcceptDebugging @ ' + ACCEPT_DEBUGGING +
     ' (base ' + BASE + ')');
"""


def load_offsets() -> tuple[str, dict]:
    """(build_id, offsets) for the installed Chrome, resolving if stale."""
    import find_offsets

    if OFFSETS_FILE.exists():
        data = json.loads(OFFSETS_FILE.read_text())
        build_id = find_offsets.current_build_id()
        if build_id and data.get("build_id") == build_id:
            return build_id, data["offsets"]
    print("[*] offsets missing/stale, resolving...")
    if find_offsets.main() != 0:
        sys.exit("offset resolution failed")
    data = json.loads(OFFSETS_FILE.read_text())
    return data["build_id"], data["offsets"]


def refresh_offsets(build_id: str, offsets: dict) -> tuple[str, dict]:
    """Re-resolve offsets if the installed Chrome build changed."""
    import find_offsets

    cur = find_offsets.current_build_id()
    if not cur or cur == build_id:
        return build_id, offsets
    print(f"[*] chrome build changed ({build_id} -> {cur}), re-resolving offsets")
    if find_offsets.main() != 0:
        print("[!] offset re-resolution failed; will retry on next attach")
        return build_id, offsets
    data = json.loads(OFFSETS_FILE.read_text())
    return data["build_id"], data["offsets"]


def build_js(offsets: dict) -> str:
    js = HOOK_JS.replace("%MODULE%", MODULE_NAME)
    js = js.replace("%ALLOW_VALUE%", str(offsets.get("allow_value", 1)))
    return js.replace("OFFSET_ACCEPT_DEBUGGING", str(offsets["accept_debugging"]))


def browser_pids() -> list[int]:
    """Main browser processes: chrome without --type= whose parent is not
    chrome itself (zygotes/renderers are sandboxed children with --type=)."""
    if IS_DARWIN:
        return browser_pids_darwin()
    if IS_WINDOWS:
        return browser_pids_windows()
    return browser_pids_linux()


def browser_pids_darwin() -> list[int]:
    import re

    out = subprocess.run(
        ["ps", "-axo", "pid=,ppid=,args="], capture_output=True, text=True
    ).stdout
    # Executable path may itself contain spaces ("Google Chrome"), so match
    # against the whole argv instead of tokenising it.
    main_re = re.compile(r"^/.*?\.app/Contents/MacOS/Google Chrome(?: |$)")
    pids: dict[int, tuple[int, str]] = {}
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        pid_s, ppid_s, args = parts
        if main_re.match(args):
            pids[int(pid_s)] = (int(ppid_s), args)
    return [
        pid
        for pid, (ppid, args) in pids.items()
        if "--type=" not in args and ppid not in pids
    ]


def browser_pids_linux() -> list[int]:
    info = {}
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            exe = proc / "exe"
            if not exe.exists() or exe.resolve().name != "chrome":
                continue
            cmd = (proc / "cmdline").read_bytes().split(b"\0")
            status = (proc / "status").read_text()
            ppid = int(
                next(l for l in status.splitlines() if l.startswith("PPid:")).split()[1]
            )
            info[int(proc.name)] = (ppid, any(a.startswith(b"--type=") for a in cmd))
        except (OSError, PermissionError, StopIteration):
            continue
    return [
        pid
        for pid, (ppid, has_type) in info.items()
        if not has_type and ppid not in info
    ]


def browser_pids_windows() -> list[int]:
    """Use WMI to find top-level chrome.exe processes on Windows."""
    command = (
        "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | "
        "Select-Object ProcessId,ParentProcessId,CommandLine | "
        "ConvertTo-Json -Compress"
    )
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                command,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        if result.returncode != 0 or not result.stdout.strip():
            return []
        rows = json.loads(result.stdout)
        if isinstance(rows, dict):
            rows = [rows]
        if not isinstance(rows, list):
            return []
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []

    info: dict[int, tuple[int, str]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        try:
            pid = int(row["ProcessId"])
            ppid = int(row["ParentProcessId"])
        except (KeyError, TypeError, ValueError):
            continue
        args = row.get("CommandLine") or ""
        info[pid] = (ppid, args)
    return [
        pid
        for pid, (ppid, args) in info.items()
        if "--type=" not in args.lower() and ppid not in info
    ]


RESCAN_INTERVAL = 2.0
ATTACH_RETRY_INTERVAL = 10.0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--status", action="store_true", help="print offsets and exit")
    args = ap.parse_args()

    build_id, offsets = load_offsets()
    print(f"[*] offsets: {json.dumps(offsets)}")
    if args.status:
        return 0

    sessions: dict[int, object] = {}
    scripts: dict[int, object] = {}
    last_attempt: dict[int, float] = {}
    stopping = False
    hint_shown = False

    def on_detached(pid: int, reason, *_rest) -> None:
        if stopping:
            return
        sessions.pop(pid, None)
        scripts.pop(pid, None)
        print(f"[!] chrome:{pid} gone ({reason}); will re-hook when it restarts")

    def try_attach(pid: int) -> bool:
        nonlocal build_id, offsets, hint_shown
        # Chrome may have been updated since the last attach.
        build_id, offsets = refresh_offsets(build_id, offsets)
        import find_offsets

        cur = find_offsets.current_build_id()
        if cur and cur != build_id:
            # Offsets are stale for this process; retry next cycle rather than
            # hook a wrong address.
            return False
        session = None
        try:
            session = frida.attach(pid)
            script = session.create_script(build_js(offsets))
            script.on(
                "message",
                lambda msg, _data=None, _pid=pid: print(
                    f"[chrome:{_pid}] {msg.get('payload', msg)}"
                ),
            )
            script.load()
        except Exception as e:
            print(f"[!] attach {pid} failed: {e}")
            if IS_DARWIN and not hint_shown:
                hint_shown = True
                print("    hint: macOS needs task_for_pid permission. Run with sudo or")
                print(
                    "    codesign the python interpreter with com.apple.security.cs.debugger"
                )
                print("    (see README).")
            elif IS_WINDOWS and not hint_shown:
                hint_shown = True
                print(
                    "    hint: Windows requires this process to run at the same or higher"
                )
                print(
                    "    integrity level as Chrome. Run the terminal as Administrator"
                )
                print("    if Chrome is elevated.")
            if session is not None:
                try:
                    session.detach()
                except Exception:
                    pass
            return False
        session.on(
            "detached", lambda reason, *rest, _pid=pid: on_detached(_pid, reason, *rest)
        )
        sessions[pid] = session
        scripts[pid] = script
        print(f"[+] hooked pid {pid}")
        return True

    print("[*] watching for Chrome - Ctrl-C to unhook and exit")
    # frida steals signal handlers while attached, so re-arm ours every cycle
    # and wake via an Event instead of relying on KeyboardInterrupt.
    stop = threading.Event()

    def request_stop(_signum=None, _frame=None) -> None:
        stop.set()

    try:
        while True:
            for sig in (signal.SIGINT, signal.SIGTERM):
                signal.signal(sig, request_stop)
            for pid in browser_pids():
                if pid in sessions:
                    continue
                now = time.monotonic()
                if now - last_attempt.get(pid, 0.0) < ATTACH_RETRY_INTERVAL:
                    continue
                last_attempt[pid] = now
                try_attach(pid)
            if stop.wait(RESCAN_INTERVAL):
                break
    except KeyboardInterrupt:
        pass
    print("\n[*] detaching (stock behavior restored)")
    stopping = True
    for s in sessions.values():
        try:
            s.detach()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
