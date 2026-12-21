# Keep the pinned official Grafana runtime while applying Alpine security
# updates before the image is published to the scanned ECR repository.
FROM grafana/grafana:13.4.0@sha256:0dcf4655bb133fe9f477dadc16c89b28d3da234b4598221ea693c391ac0d68b2

USER root
RUN apk upgrade --no-cache
USER 472
