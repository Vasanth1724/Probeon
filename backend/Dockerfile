# Same major Python version as the virtualenv the model was trained in (3.14).
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TLDEXTRACT_CACHE=/app/.tld_cache

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# Download the Public Suffix List now, so the first request is not slow.
RUN python -c "import tldextract; [tldextract.TLDExtract(include_psl_private_domains=p)('a.b.example.com') for p in (False, True)]"

# Run as a normal user, not root.
RUN useradd -m -u 10001 probeon && chown -R probeon /app
USER probeon

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/' % os.environ.get('PORT','8000'), timeout=4)"

# --proxy-headers: use the visitor's real IP (for rate limiting) behind the host's proxy.
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
