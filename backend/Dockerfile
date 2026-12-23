FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY pyproject.toml ./
COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./
RUN pip install --no-cache-dir --timeout 120 --retries 5 .
EXPOSE 8000
CMD ["sh", "-c", "alembic -c alembic.ini upgrade head && alembic -c alembic/tenant.ini upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
