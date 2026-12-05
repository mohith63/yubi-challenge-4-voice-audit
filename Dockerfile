FROM python:3.12.8-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --require-hashes=false -r /app/requirements.txt

COPY pyproject.toml README.md SUBMISSION.md Makefile /app/
COPY src /app/src
COPY tests /app/tests

RUN pytest -q

ENTRYPOINT ["python", "-m", "voice_audit.cli"]
CMD ["run", "--calls", "100000", "--workers", "0"]
