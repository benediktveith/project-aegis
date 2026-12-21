"""Detect only. The caller must enforce GuardResult.has_failures."""
import asyncio
import json
import time
import os
from pathlib import Path

from aegis import Guard
from aegis.validators.detection import ComplianceCheck
from aegis.validators.detection.compliance_check import PatternRule

from cases import cases
from aegis.validators.detection.ark_core import ArkCoreValidator


async def main():
    tasks = ["pii", "dlp"]
    if os.getenv("ARK_SEMANTIC") == "1":
        tasks.extend(["wolf", "tiger"])
    guards = {
        task: Guard(task).use(ArkCoreValidator((task,), model_dir=Path.cwd()))
        for task in tasks
    }
    email = PatternRule(id="email", patterns=[r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"])
    baseline = Guard("configured-email").use(ComplianceCheck(rules=[email]))
    for guard in [*guards.values(), baseline]:
        await guard.validate("Please summarize these minutes.")
    for i, (suite, task, text, expected) in enumerate(cases()):
        paths = [("sap_ark", guards[task])]
        if suite == "email":
            paths.append(("sap_email", baseline))
        for name, guard in paths:
            start = time.perf_counter_ns()
            result = await guard.validate(text)
            ms = (time.perf_counter_ns() - start) / 1e6
            if result.has_failures and result.failures[0].error_code not in (
                "ARK_FLAGGED", ComplianceCheck.COMPLIANCE_RULE_MATCHED
            ):
                raise RuntimeError(result.failures[0].error_code)
            print(json.dumps([i, name, suite, task, expected, result.has_failures, ms]))


if __name__ == "__main__":
    asyncio.run(main())
