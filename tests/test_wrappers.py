"""Exercise the POSIX launcher with simulated MSYS tools and a native Windows Python."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

if os.name == "nt":
    raise unittest.SkipTest("依赖 POSIX 的 pty/ssh/scp/sshpass 模拟程序；Windows 原生后端由 test_windows.py 覆盖")


ROOT = Path(__file__).resolve().parents[1]

FAKE_CYGPATH = r'''
import ntpath
import os
import sys

path = sys.argv[-1]
if not path or path.endswith('fail-mapping'):
    sys.exit(1)
if path.startswith('/') and not path.startswith('//'):
    path = 'C:/msys64' + path
if not ntpath.isabs(path):
    path = ntpath.join(os.environ['TEST_WINDOWS_CWD'], path)
print(ntpath.normpath(path).replace('\\', '/'))
'''

FAKE_PYTHON = r'''
import json
import os
import sys

args = sys.argv[1:]
if args[:1] == ['-c']:
    # version / platform probe; the copy named "python" can be made unsuitable
    ok = os.environ.get('TEST_FAKE_PY_OK', '1') == '1'
    if os.path.basename(sys.argv[0]) == 'python':
        ok = ok and os.environ.get('TEST_PATH_PY_OK', '1') == '1'
    sys.exit(0 if ok else 1)
assert os.environ['MSYS_NO_PATHCONV'] == '1'
assert os.environ['MSYS2_ARG_CONV_EXCL'] == '*'
script = args[0]
assert script.startswith('C:/msys64/'), script
print(json.dumps(args[1:]))
'''


class WindowsWrapperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ssh-mux-wrapper-test-")
        self.addCleanup(self.tmp.cleanup)
        self.bin = Path(self.tmp.name)
        self.env = dict(os.environ)
        self.env["PATH"] = str(self.bin) + os.pathsep + self.env["PATH"]
        self.env.pop("PY", None)
        self.env["TEST_WINDOWS_CWD"] = r"C:\work area"
        self.env["TEST_FAKE_PY_OK"] = "1"
        self.write_command("uname", "print('MINGW64_NT-10.0')\n")
        self.write_command("cygpath", FAKE_CYGPATH)
        self.write_command("python", FAKE_PYTHON)

    def write_command(self, name, source):
        path = self.bin / name
        path.write_text("#!" + sys.executable + "\n" + source)
        path.chmod(0o755)

    def launch(self, *args, env=None):
        return subprocess.run(
            ["/bin/sh", str(ROOT / "ssh-mux.sh"), *args],
            env=env or self.env, text=True, capture_output=True, timeout=10,
        )

    def forwarded(self, *args, env=None):
        result = self.launch(*args, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_push_resolves_relative_windows_and_posix_paths(self):
        for path in (r".\app.tar.gz", "./app.tar.gz", "app.tar.gz"):
            with self.subTest(path=path):
                self.assertEqual(
                    self.forwarded("push", "db", path, "/tmp/"),
                    ["push", "db", "C:/work area/app.tar.gz", "/tmp/"],
                )

    def test_pull_resolves_relative_directory_and_preserves_remote_path(self):
        self.assertEqual(
            self.forwarded("pull", "db", "C:/remote/path", ".\\logs\\"),
            ["pull", "db", "C:/remote/path", "C:/work area/logs"],
        )

    def test_absolute_paths_keep_drive_letters(self):
        for path, expected in (
            (r"D:\file with spaces.txt", "D:/file with spaces.txt"),
            ("/tmp/file.txt", "C:/msys64/tmp/file.txt"),
            ("C:\\", "C:/"),
            ("E:/data/x.bin", "E:/data/x.bin"),
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    self.forwarded("push", "db", path, "/tmp/")[2], expected,
                )

    def test_options_do_not_shift_local_path_position(self):
        self.assertEqual(
            self.forwarded(
                "push", "--session", "case-1", "db", "--timeout=30",
                r".\input.txt", r"/tmp/remote\path",
            ),
            ["push", "--session", "case-1", "db", "--timeout=30",
             "C:/work area/input.txt", r"/tmp/remote\path"],
        )
        self.assertEqual(
            self.forwarded(
                "pull", "--timeout", "30", "db", "/tmp/input",
                "--session=case-1", r".\output.txt",
            ),
            ["pull", "--timeout", "30", "db", "/tmp/input",
             "--session=case-1", "C:/work area/output.txt"],
        )

    def test_end_of_options_allows_local_path_starting_with_dash(self):
        self.assertEqual(
            self.forwarded("push", "db", "--", "-input.txt", "--timeout"),
            ["push", "db", "--", "C:/work area/-input.txt", "--timeout"],
        )

    def test_transport_option_preserves_path_positions(self):
        self.assertEqual(
            self.forwarded("push", "--transport", "base64", "db", r".\file", "/tmp/"),
            ["push", "--transport", "base64", "db", "C:/work area/file", "/tmp/"],
        )
        self.assertEqual(
            self.forwarded("push", "--transport", "hybrid", "--leg", "A:B=base64", "db", r".\file", "/tmp/", "--plan"),
            ["push", "--transport", "hybrid", "--leg", "A:B=base64", "db", "C:/work area/file", "/tmp/", "--plan"],
        )
        self.assertEqual(
            self.forwarded("pull", "db", "--transport=octal", "/tmp/file", r".\file"),
            ["pull", "db", "--transport=octal", "/tmp/file", "C:/work area/file"],
        )

    def test_mapping_failure_stops_before_python(self):
        result = self.launch("push", "db", "fail-mapping", "/tmp/")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_unc_paths_are_rejected(self):
        for path in (r"\\server\share\file", "//server/share/file"):
            with self.subTest(path=path):
                result = self.launch("push", "db", path, "/tmp/")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_non_transfer_arguments_are_unchanged(self):
        command = r"printf '%s' C:\remote\file"
        self.assertEqual(
            self.forwarded("exec", "db", command), ["exec", "db", command],
        )

    def test_exec_file_maps_relative_absolute_and_equals_paths(self):
        for flag in ("--file", "-f"):
            self.assertEqual(
                self.forwarded("exec", "db", flag, r".\awk script.sh"),
                ["exec", "db", flag, "C:/work area/awk script.sh"],
            )
        self.assertEqual(
            self.forwarded("exec", "db", r"--file=D:\scripts\check.sh"),
            ["exec", "db", "--file=D:/scripts/check.sh"],
        )

    def test_exec_file_options_can_precede_alias(self):
        self.assertEqual(
            self.forwarded("exec", "--file", r".\check.sh", "--session", "case1",
                           "db", "--timeout=30"),
            ["exec", "--file", "C:/work area/check.sh", "--session", "case1",
             "db", "--timeout=30"],
        )

    def test_exec_standard_input_is_not_a_path(self):
        self.assertEqual(self.forwarded("exec", "db", "--file", "-"),
                         ["exec", "db", "--file", "-"])
        self.assertEqual(self.forwarded("exec", "db", "--file=-"),
                         ["exec", "db", "--file=-"])

    def test_exec_inline_file_arguments_are_not_mapped(self):
        for args in (("exec", "db", "awk", "--file", r"C:\remote\a.awk"),
                     ("exec", "db", "--", "--file", r".\remote.sh")):
            self.assertEqual(self.forwarded(*args), list(args))

    def test_exec_file_mapping_errors_and_missing_values(self):
        for args in (("exec", "db", "--file"), ("exec", "db", "--file="),
                     ("exec", "db", "--file", "fail-mapping")):
            result = self.launch(*args)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")

    def test_old_or_non_windows_python_is_refused(self):
        # python that fails the version/platform probe and no py launcher: refuse
        # before running anything, with a hint instead of a traceback.
        env = dict(self.env)
        env["TEST_FAKE_PY_OK"] = "0"
        result = self.launch("status", env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("Python 3.10", result.stderr)

    def test_py_launcher_is_used_when_path_python_is_unsuitable(self):
        # py -3 reports a native interpreter path; that path is then probed and used.
        self.write_command("python3", FAKE_PYTHON)
        self.write_command("py", r'''
import os
import sys

if sys.argv[1:3] == ['-3', '-c']:
    print(os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), 'python3'))
else:
    sys.exit(2)
''')
        env = dict(self.env)
        env["TEST_PATH_PY_OK"] = "0"
        self.assertEqual(
            self.forwarded("exec", "db", "echo hi", env=env), ["exec", "db", "echo hi"],
        )
        # both unsuitable: refuse with a hint instead of running anything
        env["TEST_FAKE_PY_OK"] = "0"
        result = self.launch("exec", "db", "echo hi", env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("Python 3.10", result.stderr)


if __name__ == "__main__":
    unittest.main()
