# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# The demo workload image (three entry points in one image: the sandboxed workload, the readings, the no-attestation control).
# Application files are the AWS sample "confidential/secrets-manager-secret" (MIT-0), unmodified except for the SPDX header; only this Dockerfile differs:
# the base image is a build argument (lp.env DEMO_BASE_IMAGE) so a build without Docker Hub access can point it at a mirror.
# Keep the digest pin: the image digest is what the Cedar policy pins, and the KMS key is gated on the policy's measurement.
# checkov:skip=CKV_DOCKER_7: the default base image below is pinned by digest; Checkov does not resolve the ARG
ARG BASE_IMAGE=python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70
FROM ${BASE_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --requirement /app/requirements.txt

COPY attested_recipient.py /app/attested_recipient.py
COPY readings.py /app/readings.py
COPY no_attestation.py /app/no_attestation.py
COPY app.py /app/app.py

# Numeric, and the same ID the pod spec sets: the generator pins the identity from the pod spec.
USER 65534:65534

# no health check inside the sandbox: Kubernetes ignores HEALTHCHECK, and the pods of this sample run once (restartPolicy Never)
HEALTHCHECK NONE

ENTRYPOINT ["python", "/app/app.py"]
