# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2025 The Linux Foundation

# python:3.11-slim
FROM python:3.11-slim@sha256:f9fa7f851e38bfb19c9de3afbc4b86ae7176ea7aaf94535c31df5458d5849457

# Set labels for container metadata
LABEL org.opencontainers.image.title="gha-workflow-linter"
LABEL org.opencontainers.image.description="GitHub Actions workflow linter for validating action and workflow calls"
LABEL org.opencontainers.image.vendor="The Linux Foundation"
LABEL org.opencontainers.image.licenses="Apache-2.0"
LABEL org.opencontainers.image.source="https://github.com/lfreleng-actions/gha-workflow-linter"

# Install system dependencies. The base image points APT at plain HTTP
# and ships a CA bundle, so switch its sources to HTTPS first. The
# check fails the build when a source is still on HTTP, as a base
# image that moved its sources file would otherwise leave it.
RUN sed -i 's|^URIs: http://|URIs: https://|' \
        /etc/apt/sources.list.d/debian.sources && \
    if grep -rs --include='*.list' --include='*.sources' \
        '^[^#]*http://' /etc/apt; then \
        echo 'An APT source still uses plain HTTP' >&2; \
        exit 1; \
    elif [ "$?" -ne 1 ]; then \
        echo 'The APT source check could not run' >&2; \
        exit 1; \
    fi && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
        git \
        openssh-client \
        ca-certificates && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# Create non-root user for security
RUN groupadd --gid 1000 linter && \
    useradd --uid 1000 --gid linter --shell /bin/bash --create-home linter

# Set working directory
WORKDIR /app

# Copy project files
COPY pyproject.toml README.md ./
COPY src/ src/

# Install uv package manager (ghcr.io/astral-sh/uv:0.13.4)
COPY --from=ghcr.io/astral-sh/uv:0.13.4@sha256:9f130421e930bfbdc563c00740466603f8723158e90297d07957c2294640262b /uv /uvx /bin/

# The build context carries no .git, so hatch-vcs cannot derive the
# version; release builds pass the real one with --build-arg VERSION=
ARG VERSION=0.0.0

# Install gha-workflow-linter
RUN SETUPTOOLS_SCM_PRETEND_VERSION="${VERSION}" \
    uv pip install --system --no-cache .

# Switch to non-root user
USER linter

# Set up Git configuration for the container user
RUN git config --global user.name "GHA Workflow Linter" && \
    git config --global user.email "gha-workflow-linter@linuxfoundation.org" && \
    git config --global init.defaultBranch main

# Set default working directory for scans
WORKDIR /workspace

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD gha-workflow-linter --help > /dev/null || exit 1

# Default entrypoint
ENTRYPOINT ["gha-workflow-linter"]

# Default command (scan current directory)
CMD ["lint", "."]
