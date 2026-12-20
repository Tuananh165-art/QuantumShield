from __future__ import annotations

import base64
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

import boto3
from kubernetes import client, config

_SECRET_NAME = "kyverno-ecr-repository"
_NAMESPACE = "argocd"
_CHART_REPOSITORY_NAMESPACE = "quantumshield"
_CHART_NAME = "kyverno"


def _decode_secret_data(data: dict[str, str], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str):
        raise ValueError(f"repository Secret is missing {key}")
    return base64.b64decode(value, validate=True).decode("utf-8")


def build_ecr_repository_patch(
    secret: Any,
    authorization_data: dict[str, Any],
    *,
    account_id: str,
    region: str,
    now: datetime | None = None,
) -> dict[str, dict[str, str]]:
    if not re.fullmatch(r"[0-9]{12}", account_id) or not re.fullmatch(r"[a-z0-9-]+", region):
        raise ValueError("invalid ECR account or region")
    data = getattr(secret, "data", None)
    if not isinstance(data, dict) or (
        _decode_secret_data(data, "name") != _CHART_NAME
        or _decode_secret_data(data, "type") != "helm"
        or _decode_secret_data(data, "enableOCI") != "true"
        or _decode_secret_data(data, "url")
        != f"{account_id}.dkr.ecr.{region}.amazonaws.com/{_CHART_REPOSITORY_NAMESPACE}"
    ):
        raise ValueError("repository Secret does not match the expected Kyverno OCI repository")

    endpoint = authorization_data.get("proxyEndpoint")
    parsed = urlsplit(endpoint) if isinstance(endpoint, str) else None
    expected_host = f"{account_id}.dkr.ecr.{region}.amazonaws.com"
    if parsed is None or parsed.scheme != "https" or parsed.netloc != expected_host or parsed.path:
        raise ValueError("ECR returned an unexpected authorization endpoint")

    expires_at = authorization_data.get("expiresAt")
    current_time = now or datetime.now(timezone.utc)
    if (not isinstance(expires_at, datetime) or expires_at.tzinfo is None
            or expires_at.astimezone(timezone.utc) <= current_time.astimezone(timezone.utc) + timedelta(minutes=5)):
        raise ValueError("ECR authorization token is expired or too close to expiry")

    token = authorization_data.get("authorizationToken")
    if not isinstance(token, str):
        raise ValueError("ECR returned no authorization token")
    try:
        username, password = base64.b64decode(token, validate=True).decode("utf-8").split(":", 1)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("ECR returned an invalid authorization token") from exc
    if username != "AWS" or not password:
        raise ValueError("ECR returned an unexpected authorization identity")

    return {"data": {
        "username": base64.b64encode(username.encode()).decode("ascii"),
        "password": base64.b64encode(password.encode()).decode("ascii"),
    }}


def refresh_ecr_repository_secret(ecr_client: Any, core_api: Any, account_id: str, region: str) -> None:
    authorization = ecr_client.get_authorization_token(registryIds=[account_id]).get("authorizationData", [])
    if len(authorization) != 1:
        raise ValueError("ECR did not return exactly one registry authorization")
    secret = core_api.read_namespaced_secret(_SECRET_NAME, _NAMESPACE)
    patch = build_ecr_repository_patch(
        secret, authorization[0], account_id=account_id, region=region,
    )
    core_api.patch_namespaced_secret(_SECRET_NAME, _NAMESPACE, patch)


def main() -> None:
    account_id = os.environ.get("QS_ECR_REGISTRY_ID", "")
    region = os.environ.get("AWS_REGION", "")
    if not re.fullmatch(r"[0-9]{12}", account_id) or not re.fullmatch(r"[a-z0-9-]+", region):
        raise SystemExit("QS_ECR_REGISTRY_ID and AWS_REGION must identify the configured ECR registry")
    config.load_incluster_config()
    refresh_ecr_repository_secret(
        boto3.client("ecr", region_name=region), client.CoreV1Api(), account_id, region,
    )


if __name__ == "__main__":
    main()
