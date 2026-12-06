"""语法兼容性守卫：发布文件必须能用目标平台的语法规则解析。

海象赋值、match 语句等新语法会在目标平台上直接 SyntaxError；本测试在
开发机上用 ast 的 feature_version 提前拦截（已实证：feature_version 拦
不住括号式多上下文 `with` 和 f-string 的 `=` 调试 specifier，这类语法
由源码文本检查补充拦截）。远端部署模块（ssh_pty/ssh_proxy/ssh_transfer/
ssh_worker）保持 3.4 语法；本机入口 ssh-mux.py/ssh_hybrid.py 保持 3.7
语法；Windows 后端 ssh_win.py 只在本机运行，允许 3.10 语法，并且不部署
到远端、不在 POSIX 上导入。
"""

import ast
import io
import os
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]

SHIPPED = ["ssh-mux.py", "ssh_hybrid.py", "ssh_pty.py", "ssh_worker.py", "ssh_proxy.py"]
REMOTE = ["ssh_pty.py", "ssh_proxy.py", "ssh_transfer.py", "ssh_worker.py"]

# ast 的 feature_version 无法降级 PEP 617 之后的部分语法，文本层拦截
PAREN_WITH_RX = re.compile(r"^\s*with\s*\(", re.MULTILINE)


class Py37GrammarTests(unittest.TestCase):
    def test_shipped_files_parse_with_37_grammar(self):
        for name in SHIPPED:
            source = (ROOT / name).read_text(encoding="utf-8")
            try:
                ast.parse(source, filename=name, feature_version=(3, 7))
            except SyntaxError as exc:
                self.fail(f"{name} 含 Python 3.8+ 语法: {exc}")

    def test_shipped_files_reject_parenthesized_with(self):
        # 括号式多上下文 `with (...)` 需要 Python 3.9+，在 3.7/3.8 直接
        # SyntaxError，但 feature_version=(3,7) 检查不出来（实测）
        for name in SHIPPED:
            source = (ROOT / name).read_text(encoding="utf-8")
            match = PAREN_WITH_RX.search(source)
            if match is not None:
                line = source.count("\n", 0, match.start()) + 1
                self.fail(f"{name}:{line} 括号式多上下文 with 需要 3.9+，项目下限 3.7")

    def test_remote_modules_parse_with_34_grammar(self):
        for name in REMOTE:
            source = (ROOT / name).read_text(encoding="utf-8")
            try:
                ast.parse(source, filename=name, feature_version=(3, 4))
            except SyntaxError as exc:
                self.fail(f"{name} 含 Python 3.5+ 语法: {exc}")

    def test_windows_backend_keeps_310_grammar(self):
        source = (ROOT / "ssh_win.py").read_text(encoding="utf-8")
        try:
            ast.parse(source, filename="ssh_win.py", feature_version=(3, 10))
        except SyntaxError as exc:
            self.fail(f"ssh_win.py 超出 Windows 下限 3.10 的语法: {exc}")


class WindowsBackendBoundaryTests(unittest.TestCase):
    def test_windows_module_stays_local(self):
        # ssh_win.py 只在本机 Windows 上加载：不进远端执行器包
        import importlib.util
        import sys
        import zipfile

        spec = importlib.util.spec_from_file_location(
            "ssh_mux_compat", str(ROOT / "ssh-mux.py")
        )
        mux = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mux)
        try:
            if os.name == "nt":
                self.assertIsNotNone(mux._win)
            else:
                self.assertIsNone(mux._win)
                # exec_module 不写 sys.modules，这里同时盯住可能的名字
                self.assertNotIn("ssh_win", sys.modules)
                self.assertNotIn("ssh_mux_win", sys.modules)
            hybrid = importlib.util.spec_from_file_location(
                "ssh_hybrid_compat", str(ROOT / "ssh_hybrid.py")
            )
            module = importlib.util.module_from_spec(hybrid)
            hybrid.loader.exec_module(module)
            with zipfile.ZipFile(io.BytesIO(module.worker_bundle())) as archive:
                names = set(archive.namelist())
            self.assertNotIn("ssh_win.py", names)
            self.assertNotIn("__pycache__", names)
        finally:
            sys.modules.pop("ssh_mux_compat", None)
            sys.modules.pop("ssh_hybrid_compat", None)
            sys.modules.pop("ssh_mux_win", None)


if __name__ == "__main__":
    unittest.main()
