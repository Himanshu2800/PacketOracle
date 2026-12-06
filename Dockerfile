FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt && groupadd -g 10001 analyzer && useradd -u 10001 -g 10001 -M analyzer
COPY main.py ./
COPY core ./core
COPY tools ./tools
COPY ctf ./ctf
COPY live ./live
COPY detection_config.example.json intel.example.json ./
USER 10001:10001
ENTRYPOINT ["python", "main.py"]
