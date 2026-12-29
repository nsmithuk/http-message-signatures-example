FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && mkdir -p /keys/public /keys/server-private \
    && chown -R 10001:10001 /keys \
    && chmod 700 /keys/server-private

COPY app.py .
USER 10001:10001

EXPOSE 8080
# Waitress handles SIGINT and shuts down its worker threads.
STOPSIGNAL SIGINT
CMD ["python", "app.py"]
