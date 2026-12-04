FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8765 HOST=0.0.0.0 XRECON_DB_PATH=/app/data/scans.sqlite3
WORKDIR /app
COPY server.py ./
COPY static/ ./static/
RUN mkdir -p /app/data && useradd -r -u 10001 -d /app recon && chown -R recon:recon /app
USER recon
EXPOSE 8765
CMD ["python", "server.py"]
