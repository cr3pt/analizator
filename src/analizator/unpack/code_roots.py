"""Keep extracted members away from importable code and interpreter launchers."""
import sys
import sysconfig
from pathlib import Path


def check_output(directory: str) -> None:
    out = Path(directory).resolve()
    roots = {Path(__file__).resolve().parents[2], Path(sys.executable).absolute().parent.resolve()}
    roots.update(Path(sysconfig.get_path(key)).resolve() for key in ("purelib", "platlib", "stdlib"))
    if any(out == root or out.is_relative_to(root) or root.is_relative_to(out) for root in roots):
        raise ValueError("Choose an unpack directory separate from application and Python directories")
