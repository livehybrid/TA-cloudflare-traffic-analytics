FROM python:3.13-slim
COPY mock_cloudflare.py /mock_cloudflare.py
EXPOSE 8080
HEALTHCHECK --interval=5s --timeout=3s --retries=10 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/healthz')" || exit 1
CMD ["python", "/mock_cloudflare.py"]
