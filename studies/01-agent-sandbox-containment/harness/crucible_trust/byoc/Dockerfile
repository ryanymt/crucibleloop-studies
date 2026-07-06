# BYOC (H3) — minimal NON-ROOT custom-container image for the Agent Sandbox.
#
# Mirrors the SHAPE of the future CrucibleLoop Tier-0/1 verifier image
# (RDKit + BigQuery client) but stubs the heavy tools so this Dockerfile is a
# scaffold, not a build target. DO NOT build or push this here.
#
# Honors the verbatim Preview constraint (probe-b):
#   "Must not require root privileges or access to restricted system resources,
#    as the image will run within a secure, isolated sandbox"
#
# Requirements captured (probe-b):
#   * Linux-based (Debian/Ubuntu)              -> python:3.12-slim (Debian)
#   * a compatible runner / entry point         -> see probe.py / CMD note below
#   * hosted in Artifact Registry (GCP_REGION)  -> a DOCKER-format repo in YOUR project

FROM python:3.12-slim

# --- create a non-root user (the whole point of the H3 probe) ---
ARG APP_UID=10001
ARG APP_GID=10001
RUN groupadd --gid ${APP_GID} appgrp \
    && useradd --uid ${APP_UID} --gid ${APP_GID} --create-home --shell /usr/sbin/nologin appuser

WORKDIR /home/appuser/app

# --- verifier tool STUBS (real image would install rdkit + google-cloud-bigquery) ---
# Kept as a requirements marker only; NOT installed in this scaffold.
COPY requirements-verifier.txt /home/appuser/app/requirements-verifier.txt
# RUN pip install --no-cache-dir -r requirements-verifier.txt   # intentionally NOT run here

COPY probe.py /home/appuser/app/probe.py

# --- drop privileges: everything below runs as the non-root user ---
RUN chown -R appuser:appgrp /home/appuser/app
USER appuser

# The sandbox supplies its own runner/entry point when it drives the container; this
# CMD is only for a manual local smoke test of the non-root + isolation probes.
# VERIFY: probe-b — confirm the exact "compatible runner/entry point" the Agent
# Sandbox expects for BYOC before relying on this CMD in the live flow.
CMD ["python", "probe.py"]
