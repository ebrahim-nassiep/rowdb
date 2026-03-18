FROM python:3.11-slim

WORKDIR /app

# Install system deps for reportlab/pillow
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libc6-dev libffi-dev && \
    rm -rf /var/lib/apt/lists/*

# Install uv
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

# Copy dependency files first (cache layer)
COPY pyproject.toml uv.lock ./

# Install dependencies
RUN uv sync --frozen --no-dev

# Copy application code
COPY app.py member_db.py osint_scraper.py export_pdf.py import_csv.py ./
COPY ROW_OSINT_App.html ./
COPY row_members.db ./
COPY .env ./.env

EXPOSE 8788

CMD ["uv", "run", "python", "app.py"]
