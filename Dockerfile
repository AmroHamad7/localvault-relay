FROM python:3.12-slim

WORKDIR /app
COPY relay.py /app/relay.py

# Persist the sqlite DB on a volume so tokens survive restarts/redeploys.
# Mount a volume at /data (docker run -v localvault-data:/data ...).
ENV DB_PATH=/data/relay.db
VOLUME ["/data"]

EXPOSE 8080
CMD ["python", "relay.py"]
