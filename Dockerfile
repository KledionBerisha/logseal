FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY logseal ./logseal
RUN pip install --no-cache-dir .
COPY scripts ./scripts
COPY docker/entrypoint.py /usr/local/bin/logseal-entrypoint
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "/usr/local/bin/logseal-entrypoint"]
