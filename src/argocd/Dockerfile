# Derived from the exact multi-architecture digest verified with upstream
# Cosign. Update Ubuntu security packages without changing the Argo CD binary.
FROM quay.io/argoproj/argocd:v3.6.7@sha256:a7a33ec4006a976e962585ba7333777e5c065ba92e7860b4d5f8a91f6e826910

USER root
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

USER 999:999
