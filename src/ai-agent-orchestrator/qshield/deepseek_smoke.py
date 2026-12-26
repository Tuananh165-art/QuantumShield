"""One bounded, synthetic-safe DeepSeek API smoke request."""

import asyncio
import sys

from .llm import DeepSeekProviderError, DeepSeekRCAProvider, LLMSettings, SafeIncidentContext


async def _run() -> int:
    try:
        settings = LLMSettings.from_env()
        provider = DeepSeekRCAProvider(settings.api_key, settings.model)
        await provider.analyze(SafeIncidentContext(
            captured_item_count=2,
            image_scan_count=1,
            deterministic_severity="medium",
            vulnerability_counts={"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 0, "CRITICAL": 0},
        ))
    except DeepSeekProviderError as error:
        print(f"DeepSeek API smoke: FAIL; {error}. Credential and provider body omitted.")
        return 1
    except Exception as error:
        print(f"DeepSeek API smoke: FAIL; local setup failed ({type(error).__name__}). Credential omitted.")
        return 1
    print("DeepSeek API smoke: PASS; one synthetic-safe, non-thinking JSON request completed.")
    return 0


def main() -> None:
    raise SystemExit(asyncio.run(_run()))


if __name__ == "__main__":
    main()
