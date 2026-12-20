FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --create-home --uid 10001 app
WORKDIR /srv
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .
COPY demo ./demo
COPY scripts/lab.sh ./lab.sh
USER app
ENTRYPOINT ["cloudguard"]
