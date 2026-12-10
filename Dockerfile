FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TRUSTVAULT_HOST=0.0.0.0 \
    TRUSTVAULT_PORT=8000 \
    TRUSTVAULT_DATA_DIR=/var/lib/trustvault

RUN groupadd --system --gid 10001 trustvault \
    && useradd --system --uid 10001 --gid trustvault --create-home trustvault \
    && install -d -o trustvault -g trustvault /var/lib/trustvault

WORKDIR /app
COPY --chown=trustvault:trustvault app.py ./
COPY --chown=trustvault:trustvault migrations/ ./migrations/

USER trustvault
EXPOSE 8000
VOLUME ["/var/lib/trustvault"]
CMD ["python", "app.py"]
