FROM python:3.11-slim

# Thiết lập các biến môi trường chuẩn UTF-8 và unbuffered output
ENV PYTHONUNBUFFERED=1 \
    PYTHONIOENCODING=utf-8 \
    PYTHONUTF8=1 \
    DEBIAN_FRONTEND=noninteractive

# Cài đặt các gói hệ thống cần thiết (grep, curl phục vụ log-collector và healthcheck)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    grep \
    coreutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Sao chép và cài đặt các phụ thuộc Python
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Sao chép mã nguồn ứng dụng
COPY skills/ ./skills/
COPY orchestrator/ ./orchestrator/
COPY resources/ ./resources/
COPY scripts/ ./scripts/
COPY config.json .
COPY langgraph.json .
COPY main.py .
COPY run_server.py .

# Tạo sẵn các thư mục mount volume
RUN mkdir -p /app/reports /app/data /app/logs

# Mở cổng 2024 phục vụ LangGraph Studio API
EXPOSE 2024

# Lệnh mặc định: Khởi động LangGraph Studio Server qua wrapper chuẩn hóa URL 127.0.0.1
CMD ["python", "run_server.py"]
