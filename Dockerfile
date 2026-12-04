# Reproducible environment for the single-file tool.
# Build:  docker build -t url-redirect-tester .
# Run:    docker run --rm url-redirect-tester --url https://example.com/login
FROM python:3.12-slim

WORKDIR /app
COPY open_redirect_detector.py /app/open_redirect_detector.py

RUN pip install --no-cache-dir "requests>=2.20" \
    && useradd --create-home --uid 10001 detector

# Never run as root.
USER detector

ENTRYPOINT ["python3", "/app/open_redirect_detector.py"]