"""Bounded offline lifecycle checks; only owned children and loopback sockets."""
import contextlib
import ctypes
import hashlib
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

TIMEOUT = 8


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def signal_support():
    if os.name != "nt":
        return True, False
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    allocated = False
    if kernel.GetConsoleCP() == 0:
        allocated = bool(kernel.AllocConsole())
        if not allocated:
            print("SKIP Ctrl+Break: no console available for an isolated child group")
            return False, False
    return True, allocated


def main():
    fixture, cli = map(lambda p: str(Path(p).resolve()), sys.argv[1:3])
    environment = {k: v for k, v in os.environ.items() if not k.startswith("ZMTPROTO_")}
    environment.update(ZMTPROTO_API_ID="42", ZMTPROTO_API_HASH="abcdef0123456789abcdef0123456789",
                       ZMTPROTO_BOT_TOKEN="123:offline-process-test", ZMTPROTO_ALLOWED_USER_ID="100")
    can_signal, allocated_console = signal_support()
    children = []
    logs = []
    Path("out/process-tests").mkdir(parents=True, exist_ok=True)
    def cleanup():
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=TIMEOUT)
        for output in logs:
            output.close()

    try:
        with contextlib.ExitStack() as stack:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="lifecycle-", dir="out/process-tests"))
            stack.callback(cleanup)
            root = Path(directory).resolve()
            state, stop = root / "state", root / "stop"
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(4)
                listener.settimeout(TIMEOUT)
                port = listener.getsockname()[1]

                def launch(index):
                    path = root / f"child-{index}.log"
                    output = path.open("wb")
                    logs.append(output)
                    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
                    child = subprocess.Popen([fixture, str(state), str(stop), str(port)], env=environment,
                                             stdout=output, stderr=output, creationflags=flags)
                    children.append(child)
                    deadline = time.monotonic() + TIMEOUT
                    while time.monotonic() < deadline:
                        text = path.read_text(errors="replace")
                        # Debug printing can reach the redirected file in chunks.
                        # Wait for the complete readiness record, including its newline.
                        if re.search(r"^READY .+ pending_receive=true\n", text, re.MULTILINE):
                            peer, address = listener.accept()
                            require(address[0] == "127.0.0.1", "non-loopback peer")
                            peer.settimeout(TIMEOUT)
                            return child, path, peer, text
                        require(child.poll() is None, f"child exited before readiness: {text}")
                        time.sleep(0.02)
                    raise TimeoutError(f"child readiness timed out: {path.read_text(errors='replace')}")

                def quick_cli(expected, stop_path):
                    result = subprocess.run([cli, "--echo", "--state-dir", str(state), "--stop-file", str(stop_path)],
                                            env=environment, capture_output=True, timeout=TIMEOUT)
                    text = result.stderr.decode(errors="replace")
                    require((result.returncode == 0) == (expected == "clean"), f"CLI exit: {text}")
                    require(("checkpoint retained" if expected == "clean" else "StateInUse") in text, text)

                def finish(child, path, peer, via_signal):
                    try:
                        if via_signal:
                            child.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
                        else:
                            stop.write_text("stop\n")
                        code = child.wait(timeout=TIMEOUT)
                        text = path.read_text(errors="replace")
                        require(code == 0, f"child exit {code}: {text}")
                        expected = str(via_signal).lower()
                        require(f"CLEAN signal={expected} operations=0 resources=0" in text, text)
                        require("checkpoint retained" in text, text)
                        require(peer.recv(1) == b"", "child socket did not reach EOF")
                        require(child.poll() == 0, "child not reaped")
                    finally:
                        peer.close()
                    if stop.exists():
                        stop.unlink()
                    require(sorted(p.name for p in state.iterdir()) == ["checkpoint.bin", "checkpoint.lock"],
                            "unexpected state or temporary files")

                child, path, peer, ready = launch(1)
                try:
                    require("restored=false previous_pts=10 pts=11 queue=1 uncertain=false" in ready, ready)
                    cli_stop = root / "cli.stop"
                    cli_stop.write_text("stop\n")
                    # Lock acquisition precedes stop polling. Keep the real CLI
                    # offline even if a regression incorrectly permits the lock.
                    quick_cli("locked", cli_stop)
                    print("PASS quick startup refusal: real CLI reports StateInUse while child is live")
                except BaseException:
                    peer.close()
                    raise
                finish(child, path, peer, False)
                print("PASS stop-file: running session with pending receive exits cleanly; socket EOF and zero I/O")
                before = hashlib.sha256((state / "checkpoint.bin").read_bytes()).digest()
                quick_cli("clean", cli_stop)
                require(before == hashlib.sha256((state / "checkpoint.bin").read_bytes()).digest(),
                        "pre-stopped CLI changed checkpoint")
                print("PASS real CLI pre-existing stop-file: loads checkpoint, releases lock, makes no connection")
                previous_session = re.search(r"session=(\d+)", ready).group(1)
                for index in (2, 3):
                    child, path, peer, ready = launch(index)
                    try:
                        require(f"restored=true previous_pts={index + 9} pts={index + 10} queue=1 uncertain=true" in ready, ready)
                        session_id = re.search(r"session=(\d+)", ready).group(1)
                        require(session_id != previous_session, "session ID reused across process restart")
                        previous_session = session_id
                    except BaseException:
                        peer.close()
                        raise
                    via_signal = index == 2 and can_signal
                    finish(child, path, peer, via_signal)
                    if via_signal:
                        name = "Ctrl+Break" if os.name == "nt" else "SIGTERM"
                        print(f"PASS {name}: no stop-file; handler flag true, zero exit, socket EOF and zero I/O")
                    print(f"PASS restart {index - 1}: OS lock reacquired, authorization/cursor/queue/uncertainty restored, fresh session")
                # Prove the final child released its lock using the real CLI again.
                quick_cli("clean", cli_stop)
                print("PASS final lock release and bounded child reaping")
    finally:
        cleanup()
        if allocated_console:
            ctypes.WinDLL("kernel32").FreeConsole()


if __name__ == "__main__":
    main()
