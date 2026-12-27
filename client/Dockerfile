FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && mkdir -p /keys/private /keys/public \
    && chown -R 10001:10001 /keys \
    && chmod 700 /keys/private

COPY client.py generate_keys.py ./
USER 10001:10001

CMD ["python", "client.py"]
