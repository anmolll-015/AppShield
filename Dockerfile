FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY web ./web
COPY data ./data
RUN useradd --create-home --uid 10001 appuser && mkdir -p /srv/app/data/runtime && chown -R appuser:appuser /srv/app
USER appuser
# Railway injects $PORT dynamically; default to 8000 for local runs.
ENV PORT=8000
EXPOSE $PORT
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s \
  CMD python -c "import urllib.request,os; urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8000')+'/api/health', timeout=3)"
CMD uvicorn app.main:app --host 0.0.0.0 --port $PORT
