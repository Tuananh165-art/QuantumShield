import base64
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from qshield.ecr_auth import build_ecr_repository_patch, refresh_ecr_repository_secret

ACCOUNT = "123456789012"
REGION = "ap-southeast-1"
REGISTRY = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com"


def _secret():
    values = {
        "name": "kyverno",
        "type": "helm",
        "enableOCI": "true",
        "url": f"{REGISTRY}/quantumshield",
        "username": "AWS",
        "password": "bootstrap-only-placeholder",
    }
    return SimpleNamespace(data={
        key: base64.b64encode(value.encode()).decode("ascii") for key, value in values.items()
    })


def _authorization():
    return {
        "proxyEndpoint": f"https://{REGISTRY}",
        "authorizationToken": base64.b64encode(b"AWS:rotated-token").decode("ascii"),
        "expiresAt": datetime.now(timezone.utc) + timedelta(hours=12),
    }


def test_ecr_repository_patch_replaces_only_short_lived_authentication():
    patch = build_ecr_repository_patch(_secret(), _authorization(), account_id=ACCOUNT, region=REGION)

    assert patch == {"data": {
        "username": base64.b64encode(b"AWS").decode("ascii"),
        "password": base64.b64encode(b"rotated-token").decode("ascii"),
    }}


@pytest.mark.parametrize("change", [
    {"proxyEndpoint": "https://attacker.example"},
    {"authorizationToken": base64.b64encode(b"not-aws:token").decode("ascii")},
    {"expiresAt": datetime.now(timezone.utc) + timedelta(minutes=1)},
])
def test_ecr_repository_patch_rejects_untrusted_or_expiring_authorization(change):
    with pytest.raises(ValueError):
        build_ecr_repository_patch(_secret(), {**_authorization(), **change}, account_id=ACCOUNT, region=REGION)


def test_ecr_repository_patch_rejects_a_different_repository_secret():
    secret = _secret()
    secret.data["url"] = base64.b64encode(
        f"{REGISTRY}/quantumshield/kyverno".encode()
    ).decode("ascii")

    with pytest.raises(ValueError, match="does not match"):
        build_ecr_repository_patch(secret, _authorization(), account_id=ACCOUNT, region=REGION)


def test_refresh_patches_only_the_named_argocd_repository_secret():
    class Ecr:
        def get_authorization_token(self, **kwargs):
            assert kwargs == {"registryIds": [ACCOUNT]}
            return {"authorizationData": [_authorization()]}

    class CoreApi:
        patched = None

        def read_namespaced_secret(self, name, namespace):
            assert (name, namespace) == ("kyverno-ecr-repository", "argocd")
            return _secret()

        def patch_namespaced_secret(self, name, namespace, body):
            self.patched = (name, namespace, body)

    api = CoreApi()
    refresh_ecr_repository_secret(Ecr(), api, ACCOUNT, REGION)

    assert api.patched[0:2] == ("kyverno-ecr-repository", "argocd")
    assert set(api.patched[2]["data"]) == {"username", "password"}
