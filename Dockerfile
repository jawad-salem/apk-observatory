FROM python:3.12-slim-bookworm AS build
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN python -m pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt gunicorn==23.0.0

FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/home/observatory
RUN apt-get update && apt-get install -y --no-install-recommends apksigner default-jre-headless \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 observatory
WORKDIR /app
COPY --from=build /wheels /wheels
RUN python -m pip install --no-index --no-cache-dir /wheels/*.whl && rm -rf /wheels
COPY aab_manifest.py packages.py app.py apk_evidence.py code_review.py core.py database.py pdf_generator.py privacy_engine.py ./
COPY analyzer/ analyzer/
COPY static/ static/
COPY templates/ templates/
COPY research/botnet_model.json research/
RUN mkdir -p instance && chown observatory:observatory instance
USER observatory
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s CMD ["python","-c","import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health',timeout=3).close()"]
CMD ["gunicorn","--bind=0.0.0.0:5000","--workers=1","--threads=6","--timeout=300","--graceful-timeout=240","app:app"]
