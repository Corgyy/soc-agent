import sys
import os
import signal
import subprocess

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

def main():
    """
    Wrapper khởi động máy chủ LangGraph Studio Server trong Docker.
    
    Giải quyết vấn đề:
    - Trong Docker, máy chủ cần lắng nghe trên 0.0.0.0 để Docker port forwarding hoạt động.
    - Tuy nhiên, trình duyệt trên máy Host (Windows/Chrome) không cho phép truy cập địa chỉ 0.0.0.0.
    - Script này tự động chuẩn hóa URL hiển thị trên terminal thành http://127.0.0.1:2024,
      giúp người dùng click hoặc copy link là mở được ngay giao diện Studio trên trình duyệt.
    """
    cmd = ["langgraph", "dev", "--host", "0.0.0.0", "--port", "2024", "--no-browser"]
    if len(sys.argv) > 1:
        cmd.extend(sys.argv[1:])

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="ignore",
        bufsize=1
    )

    def handle_signal(sig, frame):
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    for line in iter(proc.stdout.readline, ""):
        # Thay thế địa chỉ 0.0.0.0 thành 127.0.0.1 để link Studio mở được ngay trên trình duyệt máy Host
        clean_line = (
            line.replace("http://0.0.0.0:2024", "http://127.0.0.1:2024")
                .replace("0.0.0.0:2024", "127.0.0.1:2024")
        )
        sys.stdout.write(clean_line)
        sys.stdout.flush()

    proc.wait()
    sys.exit(proc.returncode)

if __name__ == "__main__":
    main()
