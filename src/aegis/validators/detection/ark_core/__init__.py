"""Opt-in local text validator for Aegis Guard."""
import asyncio
from pathlib import Path

from aegis.metadata import GuardMetadata
from aegis.validators.base import BaseValidator, ContentView, FailedResult, PassedResult, ValidationResult

from ._scanner import LocalScanner


class ArkCoreValidator(BaseValidator):
    """Reject the first configured match. Check GuardResult.has_failures before forwarding."""

    def __init__(self, checks: tuple[str, ...] = ("pii", "dlp"), *, model_dir: Path | None = None):
        self._scanner = LocalScanner(checks, model_dir)

    async def validate(self, view: ContentView, metadata: GuardMetadata | None = None) -> ValidationResult:
        try:
            match = await asyncio.to_thread(self._scanner.first_match, view.render())
        except Exception:
            return FailedResult(
                validator_name=self.name,
                error_code="ARK_UNAVAILABLE",
                error_message="Local classification failed",
            )
        if match is None:
            return PassedResult(validator_name=self.name)
        return FailedResult(
            validator_name=self.name,
            error_code="ARK_FLAGGED",
            error_message="Local policy matched",
            details={"check": match},
        )
