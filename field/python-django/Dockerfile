FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py serve.py test_app.py traffic.py watchlist.json expected.json manifest.json ./

ENV PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["gunicorn", "app:application", "--bind", "0.0.0.0:8000", "--workers", "3", "--max-requests", "10"]
