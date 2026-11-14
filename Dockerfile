FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md ./
COPY phantomnet/ ./phantomnet/
COPY config/ ./config/

RUN python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip install --no-cache-dir ".[dashboard,context]"

EXPOSE 8000

CMD ["uvicorn", "phantomnet.api.dashboard:app", "--host", "0.0.0.0", "--port", "8000"]
