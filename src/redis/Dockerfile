# Keep the official Redis runtime and pinned upstream source while installing
# patched Alpine runtime packages before the image is published.
FROM redis@sha256:2bde1a2433be5f310d1be735ac9024348caee9e03de84e20f17bc324d8c04177

USER root
RUN apk upgrade --no-cache
USER redis
