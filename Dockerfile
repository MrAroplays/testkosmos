FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN mkdir -p /data/projects

# Run as a non-root user. The data volume is chowned so project venvs and
# the runtime state directory stay writable.
RUN useradd --create-home --uid 10001 aro \
    && chown -R aro:aro /app /data
USER aro

EXPOSE 8080

# One worker with threads: the process supervisor owns the child processes,
# so a second worker would try to own them too. Threads keep the SSE console
# streams and the file manager responsive. --timeout is generous because the
# console stream is a long-lived response.
CMD ["gunicorn", "wsgi:app", \
     "--bind", "0.0.0.0:8080", \
     "--workers", "1", \
     "--threads", "16", \
     "--worker-class", "gthread", \
     "--timeout", "120", \
     "--graceful-timeout", "30", \
     "--access-logfile", "-", \
     "--error-logfile", "-"]
