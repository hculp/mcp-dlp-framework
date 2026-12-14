FROM python:3.13-slim

WORKDIR /app

# Install runtime dependencies (redis, pyyaml, pytest) cleanly
COPY pyproject.toml requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY policies ./policies
COPY src ./src
COPY scripts ./scripts
COPY tests ./tests

ENV PYTHONPATH=/app/src
ENV PYTHONUNBUFFERED=1

CMD ["python", "scripts/docker_e2e_demo.py"]
