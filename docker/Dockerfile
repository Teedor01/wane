# Wane Tether services. BASE_IMAGE defaults to the locally built wane-base:local (scripts/build_local_base_image.sh), because Docker Hub
# may be unreachable; use --build-arg BASE_IMAGE=python:3.12-slim (plus pip install -r requirements.txt) where it is reachable.
ARG BASE_IMAGE=wane-base:local
FROM ${BASE_IMAGE}
ENV PYTHONPATH=/opt/deps:/app/src PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY src /app/src
WORKDIR /app
ENTRYPOINT ["python3", "-m", "wane.tether.services"]
