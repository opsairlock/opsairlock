FROM python:3.11-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE server.json ./
COPY opsairlock ./opsairlock

RUN pip install --no-cache-dir . && adduser --disabled-password --gecos "" appuser

USER appuser
ENTRYPOINT ["opsairlock-mcp"]
