# PhantomNet Honeypot - Docker Image
# Multi-stage build for minimal production image

# =============================================================================
# Build Stage
# =============================================================================
FROM python:3.12-slim AS builder

# Install system dependencies for building
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libfuse3-dev \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy requirements first for better caching
COPY requirements.txt requirements-phantomnet.txt ./

# Install Python dependencies
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir -r requirements-phantomnet.txt

# =============================================================================
# Runtime Stage
# =============================================================================
FROM python:3.12-slim AS runtime

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    libfuse3-3 \
    fuse3 \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user for security
RUN groupadd -r phantomnet && useradd -r -g phantomnet -m -d /home/phantomnet phantomnet

# Set working directory
WORKDIR /app

# Copy Python packages from builder
COPY --from=builder /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin

# Copy application code
COPY --chown=phantomnet:phantomnet app/ ./app/
COPY --chown=phantomnet:phantomnet dashboard/ ./dashboard/
COPY --chown=phantomnet:phantomnet data/ ./data/
COPY --chown=phantomnet:phantomnet README.md ./

# Create directories for runtime data
RUN mkdir -p /app/data /app/logs /tmp/phantomnet-mount && \
    chown -R phantomnet:phantomnet /app/data /app/logs /tmp/phantomnet-mount

# Switch to non-root user
USER phantomnet

# Environment variables
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PHANTOMNET_OLLAMA_URL=http://host.docker.internal:11434/api/generate \
    PHANTOMNET_MODEL=llama3.2:3b \
    PHANTOMNET_API_KEY= \
    PHANTOMNET_RATE_WINDOW=60 \
    PHANTOMNET_RATE_MAX=30 \
    PHANTOMNET_SESSION_TTL=3600 \
    PHANTOMNET_MAX_SESSIONS=500

# Expose ports
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/health', timeout=5)" || exit 1

# Default command - run the FastAPI server
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

# =============================================================================
# Alternative Commands (use with docker run --entrypoint)
# =============================================================================
# Run FUSE mount: docker run --device /dev/fuse --cap-add SYS_ADMIN \
#   --entrypoint python -m app.filesystem.fuse_adapter /tmp/phantomnet-mount
# Run CLI shell: docker run -it --entrypoint python -m app.terminal