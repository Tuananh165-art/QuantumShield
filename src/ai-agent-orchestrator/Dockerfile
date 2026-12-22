FROM python:3.14.11-slim-trixie@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76 AS build

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONPATH=/app
WORKDIR /app
COPY requirements.lock ./
RUN python -m pip install --no-cache-dir --no-deps --require-hashes -r requirements.lock
COPY qshield ./qshield
RUN python -c "import qshield"
RUN set -eux; \
    mkdir -p /runtime-libs; \
    for library in libbz2.so.1.0 libcrypto.so.3 libdb-5.3.so libffi.so.8 libgcc_s.so.1 libgdbm.so.6 liblzma.so.5 libncursesw.so.6 libpanelw.so.6 libreadline.so.8 libsqlite3.so.0 libssl.so.3 libstdc++.so.6 libtinfo.so.6 libzstd.so.1 libz.so.1; do \
      cp -L "/lib/x86_64-linux-gnu/${library}" "/runtime-libs/${library}"; \
    done; \
    rm -f /usr/local/lib/python3.14/lib-dynload/_uuid*.so; \
    rm -rf /usr/local/lib/python3.14/ensurepip/_bundled \
      /usr/local/lib/python3.14/site-packages/pip \
      /usr/local/lib/python3.14/site-packages/pip-*.dist-info \
      /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.14

# Keep the build toolchain and Debian administration utilities out of the
# runtime. Chainguard's minimal glibc runtime is patched independently of the
# Debian 13 base while remaining ABI-compatible with the Python build stage.
FROM cgr.dev/chainguard/glibc-dynamic:latest@sha256:8d154854285799e1f29d173513103a977f92d5445dd67477cda6d81c63f6042d

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app PATH=/usr/local/bin:/usr/bin:/bin LD_LIBRARY_PATH=/usr/local/lib/python-shared
COPY --from=build /usr/local/ /usr/local/
COPY --from=build /runtime-libs/ /usr/local/lib/python-shared/
COPY --from=build --chown=10001:10001 /app/ /app/
WORKDIR /app
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/python3.14"]
