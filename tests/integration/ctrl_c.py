#!/usr/bin/env python3
"""Interactive Ctrl-C smoke test.

This needs a real terminal, so it is kept separate from the output-golden
harness. It compiles a spinning fixture, runs minidbg under a pty, continues
into the infinite loop, sends Ctrl-C, and verifies that the debugger returns
to the prompt instead of dying.

    python3 tests/integration/ctrl_c.py --mydbg ./build/mydbg
"""

import argparse
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import fcntl
import struct
import termios

SPIN_SOURCE = """\
int main() {
    volatile int x = 0;
    for (;;) { x = x + 1; }
    return 0;
}
"""


class PtySession:
    def __init__(self, argv):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            # A pty has no window size unless its terminal emulator sets one.
            # Without this linenoise waits for a cursor-position response.
            fcntl.ioctl(1, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
            os.execv(argv[0], argv)
        self.buffer = b""
        self.position = 0

    def read_until(self, marker, timeout=8.0):
        end = time.time() + timeout
        while time.time() < end:
            index = self.buffer[self.position:].find(marker)
            if index >= 0:
                self.position += index + len(marker)
                return True
            ready, _, _ = select.select([self.fd], [], [], 0.2)
            if ready:
                try:
                    data = os.read(self.fd, 4096)
                except OSError:
                    return False
                if not data:
                    return False
                self.buffer += data
        return False

    def send(self, text):
        os.write(self.fd, text)

    def close(self):
        try:
            os.close(self.fd)
        except OSError:
            pass
        try:
            os.kill(self.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            os.waitpid(self.pid, 0)
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mydbg", required=True)
    parser.add_argument("--cxx", default=os.environ.get("CXX", "g++"))
    args = parser.parse_args()

    mydbg = os.path.abspath(args.mydbg)
    if not os.path.isfile(mydbg):
        print("error: mydbg not found: %s" % mydbg)
        return 1

    workdir = tempfile.mkdtemp(prefix="minidbg-pty-")
    source = os.path.join(workdir, "spin.cpp")
    target = os.path.join(workdir, "spin")
    try:
        with open(source, "w", encoding="utf-8") as handle:
            handle.write(SPIN_SOURCE)
        compile_result = subprocess.run(
            [args.cxx, "-g", "-O0", "-gdwarf-4", source, "-o", target],
            capture_output=True,
            text=True,
        )
        if compile_result.returncode != 0:
            print("compile failed:\n" + compile_result.stderr)
            return 1

        session = PtySession([mydbg, "--args", target])
        try:
            checks = [
                ("initial prompt", lambda: session.read_until(b"minidbg> ")),
                ("break command", lambda: (session.send(b"break main\r"),
                                           session.read_until(b"Set breakpoint"),
                                           session.read_until(b"minidbg> "))[1:]),
                ("hit breakpoint", lambda: (session.send(b"c\r"),
                                            session.read_until(b"Hit breakpoint"),
                                            session.read_until(b"minidbg> "))[1:]),
            ]
            for name, check in checks:
                result = check()
                if not (all(result) if isinstance(result, tuple) else result):
                    print("FAIL: %s" % name)
                    print(session.buffer.decode("utf-8", "replace")[-1000:])
                    return 1

            session.send(b"c\r")  # run into the infinite loop
            time.sleep(0.5)
            session.send(b"\x03")  # Ctrl-C
            if not session.read_until(b"Program stopped", timeout=6.0) or not session.read_until(b"minidbg> "):
                print("FAIL: Ctrl-C did not return to the prompt")
                print(session.buffer.decode("utf-8", "replace")[-1000:])
                return 1

            text = session.buffer.decode("utf-8", "replace")
            if "Interrupt" not in text and "SIGSTOP" not in text:
                print("FAIL: no interrupt stop was reported")
                print(text[-1000:])
                return 1

            session.send(b"quit\r")
            time.sleep(0.3)
            print("Ctrl-C smoke test passed")
            return 0
        finally:
            session.close()
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
