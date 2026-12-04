FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

RUN useradd --create-home --uid 10001 app

COPY --chown=app:app . .

USER app

EXPOSE 5000

CMD ["gunicorn", "--preload", "-w", "4", "-b", "0.0.0.0:5000", "--access-logformat", "%(h)s \"%(m)s %(U)s %(H)s\" %(s)s %(b)s %(L)s", "--access-logfile", "-", "run:app"]
