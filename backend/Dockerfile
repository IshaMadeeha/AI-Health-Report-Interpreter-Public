FROM python:3.11-slim-bookworm

# Avoid prompts from debconf and configure Python runtime
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=5000 \
    FLASK_DEBUG=false

# Install system dependencies: Tesseract OCR engine and English language training data
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    tesseract-ocr-eng \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Set working directory inside container
WORKDIR /app

# Install Python dependencies first for caching layers
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend application source code
COPY . .

# Ensure isolated uploads directory exists
RUN mkdir -p uploads

# Expose backend service port
EXPOSE 5000

# Start Flask via Gunicorn using conservative production configuration
CMD ["gunicorn", "--config", "gunicorn.conf.py", "app:app"]
