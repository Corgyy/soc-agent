import inspect
import os
from functools import wraps
from typing import Callable, Dict, Tuple, Optional
from orchestrator.analyst_debugger import debugger

# Bộ nhớ đệm dòng code tránh đọc đĩa nhiều lần (qualname -> (file_path, line_range, docstring))
_LINE_CACHE: Dict[str, Tuple[str, str, str]] = {}


def get_code_metadata(func: Callable) -> Tuple[str, str, str]:
    """
    Trích xuất siêu dữ liệu (file_path, line_range, docstring) một cách an toàn.
    Sử dụng inspect.unwrap để lấy hàm gốc, có cache và bọc try-except chống sập (Zero-Crash).
    """
    qualname = getattr(func, "__qualname__", getattr(func, "__name__", str(func)))
    if qualname in _LINE_CACHE:
        return _LINE_CACHE[qualname]

    try:
        real_func = inspect.unwrap(func)
        source_file = inspect.getsourcefile(real_func) or getattr(real_func, "__file__", None) or "unknown_file"
        clean_path = str(source_file).replace("\\", "/")
        lines, start_line = inspect.getsourcelines(real_func)
        end_line = start_line + len(lines) - 1
        doc = inspect.getdoc(real_func) or "Không có docstring mô tả."
        res = (clean_path, f"Dòng {start_line} - {end_line}", doc)
    except Exception:
        # Fallback an toàn nếu code chạy trong bytecode, exec, hoặc môi trường stripped source
        res = ("dynamic_module", "Dòng N/A (Dynamic/Wrapped)", "Thực thi hàm động.")

    _LINE_CACHE[qualname] = res
    return res


def audit_step(phase: str, intent_description: str):
    """
    Decorator tự động ghi nhận vị trí file, hàm, dải dòng code
    hoàn toàn an toàn (Zero-Crash, Zero-Overhead, Unwrapped).
    """
    def decorator(func: Callable):
        # Nạp trước metadata vào cache khi import/định nghĩa hàm
        get_code_metadata(func)

        @wraps(func)
        def wrapper(*args, **kwargs):
            file_path, line_range, docstring = get_code_metadata(func)
            func_name = getattr(func, "__name__", "unknown_func")
            debugger.record_code_execution_fact(
                phase=phase,
                file_path=file_path,
                func_name=func_name,
                line_range=line_range,
                intent=intent_description,
                docstring=docstring
            )
            return func(*args, **kwargs)
        return wrapper
    return decorator
