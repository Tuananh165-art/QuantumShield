#!/usr/bin/env bash
set -euo pipefail

fail() { printf '%s\n' "$1" >&2; exit 1; }

: "${VERSION:?VERSION is required}"
: "${REPO_PREFIX:?REPO_PREFIX is required}"
: "${PROJECT_ID:?PROJECT_ID is required}"

[[ "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'VERSION must use vX.Y.Z.'
[[ "$PROJECT_ID" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]] || fail 'PROJECT_ID is not a valid Google Cloud project ID.'
[[ "$REPO_PREFIX" =~ ^[a-z0-9-]+-docker\.pkg\.dev/[a-z][a-z0-9-]{4,28}[a-z0-9]/[a-z][a-z0-9-]{0,62}$ ]] || fail 'REPO_PREFIX must be one Artifact Registry host/project/repository path.'

[[ "$PROJECT_ID" == "online-boutique-ci" ]] || fail 'PROJECT_ID must be the approved release project.'
[[ "$REPO_PREFIX" == "us-central1-docker.pkg.dev/online-boutique-ci/microservices-demo" ]] \
  || fail 'REPO_PREFIX must be the approved release Artifact Registry repository.'
