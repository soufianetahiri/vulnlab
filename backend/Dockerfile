FROM python:3.12-slim

# Non-root by default; the lab is vulnerable at the app layer, no need to also
# hand out root in the container.
RUN useradd -m -u 10001 lab
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY static ./static
# Tests are the reference solutions / regression suite, so they ship with the
# image and can be run with one command: docker compose exec backend pytest
COPY tests ./tests

USER lab
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
