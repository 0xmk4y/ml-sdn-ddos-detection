# Use Python 3.8 slim image
FROM python:3.8-slim-bullseye

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    net-tools \
    curl \
    wget \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Create necessary directories
RUN mkdir -p /app/logs /app/data

# Set environment variables
ENV FLASK_APP=api/app.py
ENV FLASK_ENV=production
ENV PYTHONPATH=/app

# Expose ports
EXPOSE 5000 6653 8080

# Create entrypoint script
RUN echo '#!/bin/bash\n\
set -e\n\
\n\
# Function to check if a port is available\n\
check_port() {\n\
    local port=$1\n\
    if netstat -tuln | grep -q ":$port "; then\n\
        echo "Port $port is already in use"\n\
        return 1\n\
    fi\n\
    return 0\n\
}\n\
\n\
# Wait for Ryu controller to be ready\n\
wait_for_ryu() {\n\
    echo "Waiting for Ryu controller to be ready..."\n\
    for i in {1..30}; do\n\
        if curl -s http://localhost:8080/stats/switches > /dev/null 2>&1; then\n\
            echo "Ryu controller is ready!"\n\
            return 0\n\
        fi\n\
        echo "Attempt $i/30: Ryu not ready yet, waiting..."\n\
        sleep 2\n\
    done\n\
    echo "Warning: Ryu controller may not be ready"\n\
    return 1\n\
}\n\
\n\
# Start Ryu controller in background\n\
echo "Starting Ryu controller..."\n\
if check_port 8080 && check_port 6653; then\n\
    python controller.py &\n\
    RYU_PID=$!\n\
    echo "Ryu controller started with PID: $RYU_PID"\n\
else\n\
    echo "Required ports are in use. Exiting."\n\
    exit 1\n\
fi\n\
\n\
# Wait for Ryu to be ready\n\
wait_for_ryu\n\
\n\
# Start Flask application\n\
echo "Starting Flask DDoS Monitor..."\n\
exec python api/app.py\n\
' > /app/entrypoint.sh

RUN chmod +x /app/entrypoint.sh

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD curl -f http://localhost:5000/api/status || exit 1

# Run the application
ENTRYPOINT ["/app/entrypoint.sh"]