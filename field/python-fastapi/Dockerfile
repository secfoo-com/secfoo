FROM python:3.12-slim

WORKDIR /app
RUN pip install --no-cache-dir fastapi==0.115.6 uvicorn==0.34.0
COPY vuln_pkg.py app.py test_app.py traffic.py watchlist.json expected.json manifest.json ./

ENV PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["python", "app.py", "--port", "8000"]
