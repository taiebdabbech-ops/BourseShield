FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install ".[dashboard]"

COPY data ./data
COPY .streamlit ./.streamlit
# Train the model at build time so the container starts ready to analyse logs.
RUN bourseshield train --logs data/logs_normal.txt --model models/anomaly_model.pkl

RUN useradd --create-home bourseshield && chown -R bourseshield /app
USER bourseshield

EXPOSE 8501
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8501/_stcore/health')"
CMD ["streamlit", "run", "src/bourseshield/dashboard.py", "--server.address=0.0.0.0", "--server.port=8501"]
