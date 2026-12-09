# API only. The Windows collector needs a real Windows host; Ollama runs on the host machine.
FROM python:3.12-slim
WORKDIR /app
COPY backend ./backend
RUN pip install --no-cache-dir fastapi uvicorn
ENV SENTINEL_DB=/data/sentinel.db OLLAMA_URL=http://host.docker.internal:11434
EXPOSE 8000
CMD ["uvicorn", "backend.app.api:app", "--host", "0.0.0.0", "--port", "8000"]
