FROM python:3.13-slim

WORKDIR /app

# Install the libraries first, so Docker can reuse this step
# when only the code has changed.
# The lock file lists every library with its checksum.
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

COPY *.py ./
COPY static ./static

# Run as an ordinary user, not as the administrator (root).
RUN useradd --no-create-home patchsonar
USER patchsonar

EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
