FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY static ./static
COPY sample_logs ./sample_logs
# run as a non-root user
RUN useradd --create-home appuser
USER appuser
EXPOSE 8000
# the platform injects PORT; GEMINI_API_KEY is injected as a secret env var, never baked into the image
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
