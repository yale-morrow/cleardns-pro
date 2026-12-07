FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/app/data
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -r -u 10001 -d /app cleardns
COPY cleardns ./cleardns
RUN mkdir -p /app/data && chown -R cleardns:cleardns /app
USER cleardns
EXPOSE 8053
CMD ["uvicorn", "cleardns.app:app", "--host", "0.0.0.0", "--port", "8053", "--no-access-log", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1"]
