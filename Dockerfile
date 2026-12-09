# syntax=docker/dockerfile:1
# mr-server-management API image (plan 1.12, 1.13, 1.17; D6, D9; T42A).
# Base: python:3.14-slim-trixie pinned by the digest of its multi-arch index (registry API, 2026-12-09).
# Build: the hash-pinned runtime requirements into /opt/venv; runtime: the venv + exactly the paths of
# docker/app-modules.txt under /app (tests/test_image_layout.py keeps both in step), uid 10001, no shell entry.

FROM python:3.14-slim-trixie@sha256:38252129834048ebaf378a26f982717f92dc6328708291e8638eb3d9c5940e58 AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1
COPY requirements/api.lock /tmp/api.lock
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-deps --require-hashes --only-binary=:all: -r /tmp/api.lock

FROM python:3.14-slim-trixie@sha256:38252129834048ebaf378a26f982717f92dc6328708291e8638eb3d9c5940e58 AS runtime
LABEL org.opencontainers.image.source="https://github.com/ElTabaco/mr-server-management" \
      org.opencontainers.image.description="mr-server-management inventory API" \
      org.opencontainers.image.licenses="MIT"
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MSM_MIGRATIONS_DIR=/app/migrations
RUN groupadd --system --gid 10001 msm \
    && useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin msm
COPY --from=build /opt/venv /opt/venv
# BEGIN app-modules (generated from docker/app-modules.txt)
COPY src/msm_api/ /app/msm_api/
COPY src/msm_inventory/__init__.py /app/msm_inventory/__init__.py
COPY src/msm_inventory/atomic.py /app/msm_inventory/atomic.py
COPY src/msm_inventory/gaps.py /app/msm_inventory/gaps.py
COPY src/msm_inventory/lanes.py /app/msm_inventory/lanes.py
COPY src/msm_inventory/llm_record.py /app/msm_inventory/llm_record.py
COPY src/msm_inventory/parsers/__init__.py /app/msm_inventory/parsers/__init__.py
COPY src/msm_inventory/parsers/errors.py /app/msm_inventory/parsers/errors.py
COPY src/msm_inventory/parsers/lock_audit.py /app/msm_inventory/parsers/lock_audit.py
COPY src/msm_inventory/safety.py /app/msm_inventory/safety.py
COPY src/msm_inventory/secret_guard.py /app/msm_inventory/secret_guard.py
COPY src/msm_inventory/snapshot.py /app/msm_inventory/snapshot.py
COPY src/msm_inventory/sources.py /app/msm_inventory/sources.py
COPY src/msm_inventory/validate.py /app/msm_inventory/validate.py
COPY src/msm_inventory/yamltags.py /app/msm_inventory/yamltags.py
COPY migrations/ /app/migrations/
# END app-modules
WORKDIR /app
USER 10001:10001
EXPOSE 8080
# the migrate initContainer runs: python -m msm_api.migrate
CMD ["python", "-m", "msm_api.main"]
