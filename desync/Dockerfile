FROM python:3.12-slim

# Dependency-free: the desync rig is pure Python stdlib, so there is nothing
# to install. Non-root for the usual reason.
RUN useradd -m -u 10002 desync
WORKDIR /app

COPY *.py ./

USER desync
EXPOSE 9000 9010
CMD ["python", "run_all.py"]
