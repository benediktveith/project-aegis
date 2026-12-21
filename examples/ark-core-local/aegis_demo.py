"""Detect only. The caller must enforce GuardResult.has_failures."""
import asyncio
import json
import time

from aegis import Guard, FailedResult, PassedResult
from aegis.validators.detection import ComplianceCheck
from aegis.validators.detection.compliance_check import PatternRule

from cases import cases
from layer import Layer


class ArkValidator:
    def __init__(self, layer, task):
        self.layer, self.task = layer, task
        self.name = "ark-" + task

    async def validate(self, view, metadata=None):
        hit = await asyncio.to_thread(self.layer.detect, self.task, view.render())
        if hit:
            return FailedResult(validator_name=self.name, error_code="FLAGGED", error_message=self.task)
        return PassedResult(validator_name=self.name)


async def main():
    layer = Layer()
    guards = {task: Guard(task).use(ArkValidator(layer, task))
              for task in ("pii", "dlp", *layer.models)}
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
                "FLAGGED", ComplianceCheck.COMPLIANCE_RULE_MATCHED
            ):
                raise RuntimeError(result.failures[0].error_code)
            print(json.dumps([i, name, suite, task, expected, result.has_failures, ms]))


if __name__ == "__main__":
    asyncio.run(main())
