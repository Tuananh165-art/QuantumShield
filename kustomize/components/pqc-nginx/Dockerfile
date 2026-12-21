FROM nginx:1.29.4-alpine@sha256:4870c12cd2ca986de501a804b4f506ad3875a0b1874940ba0a2c7f763f1855b2

RUN apk upgrade --no-cache

RUN apk add --no-cache openssl

RUN set -eux; \
    openssl version | grep -E 'OpenSSL 3\.([5-9]|[1-9][0-9]+)\.'; \
    openssl list -tls1_3 -tls-groups | grep -E '(^|:)X25519MLKEM768(:|$)'; \
    nginx -V 2>&1 | grep -E 'built with OpenSSL 3\.([5-9]|[1-9][0-9]+)\.'
