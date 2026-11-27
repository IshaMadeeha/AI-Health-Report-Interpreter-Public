"""
Production Gunicorn WSGI configuration for AI Health Report Interpreter backend.
"""

import os

# Server socket binding
bind = f"0.0.0.0:{os.getenv('PORT', '5000')}"

# Worker processes and threading model
# 1 worker process with 2 threads (gthread) allows Render health check requests (GET /)
# to be served promptly on an idle thread while a long-running PDF OCR extraction is active,
# preventing health-check starvation and premature container SIGTERM on Render Free.
workers = int(os.getenv("WEB_CONCURRENCY", "1"))
threads = int(os.getenv("GUNICORN_THREADS", "2"))
worker_class = "gthread"

# Request timeout: allow sufficient time for OCR / LLM report parsing (120s)
timeout = int(os.getenv("GUNICORN_TIMEOUT", "120"))
keepalive = 5

# Logging to stdout/stderr
accesslog = "-"
errorlog = "-"
loglevel = os.getenv("LOG_LEVEL", "info")

# Worker recycling to prevent memory bloat over time
max_requests = 1000
max_requests_jitter = 50
