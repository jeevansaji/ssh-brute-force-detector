FROM python:3.10-slim

# Install system dependencies (iptables and supervisor)
RUN apt-get update && \
    apt-get install -y --no-install-recommends iptables supervisor && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Create directories for logs and data persistence
RUN mkdir -p /app/data /app/logs

# Copy configuration and project code
COPY supervisord.conf /app/supervisord.conf
COPY config.json.example /app/config.json.example
COPY requirements.txt /app/requirements.txt
COPY src/ /app/src/
COPY scripts/ /app/scripts/

# Run supervisord as the entry process
CMD ["/usr/bin/supervisord", "-c", "/app/supervisord.conf"]
