# Local Ark Core validator

Import `ArkCoreValidator` from the fork's installed Aegis package. Native checks need only `patronus-ark-core==0.1.21` in addition to Aegis. Install optional model dependencies and prepare weights only when enabling Wolf or Tiger. Construct the validator once at application startup. Scans run via asyncio.to_thread and share a lock per validator.

```python
import asyncio
from aegis import Guard
from aegis.validators.detection.ark_core import ArkCoreValidator

guard = Guard("privacy").use(ArkCoreValidator(("pii", "dlp")))

async def check(text: str) -> bool:
    result = await guard.validate(text)
    return not result.has_failures

print(asyncio.run(check("Contact alice@example.org")))  # False
```

To add semantic checks, pass `checks=("pii", "dlp", "wolf", "tiger")` and `model_dir=Path("/path/to/models")`. Model files must be present at startup. The first matching check returns ARK_FLAGGED with a check name. Scan errors return ARK_UNAVAILABLE. Enforce has_failures before forwarding text. The validator uses the rendered ContentView and leaves the original content intact.

From the fork root run `PYTHONPATH=src ARK_MODELS=/path/to/models python -m unittest tests/validators/detection/test_ark_core.py` with the dependencies installed. The semantic test uses real model files.

Ark Core 0.1.21 scans for structured PII and DLP evidence spans. Optional Wolf Edge and Tiger Small classifiers run alongside Core on CPU using ONNX Runtime. The model path accepts one window of up to 2,048 tokens and uses a strict positive probability above 0.5. Inputs outside that window raise an error.

## Smoke test

Start in the root of the fork on the PR branch with Python 3.13. Use a scratch directory so downloaded data stays outside the repository. The smoke run requires no model files.

```sh
fork="$PWD"
work=$(mktemp -d)
cp "$fork"/examples/ark-core-local/*.py "$work/"
cd "$work"
uv venv --python 3.13 py
uv pip install --python py/bin/python patronus-ark-core==0.1.21 onnxruntime==1.32.0 tokenizers==0.22.2
uv pip install --python py/bin/python "$fork"
py/bin/python aegis_demo.py
```

## Public fixtures

Use these commands from the example directory. The pinned synthetic data generator is Python source. Review it before running. The generator and fixtures keep their original licenses.

```sh
set -e
base=https://raw.githubusercontent.com/patronus-protect/patronus-security/b8815acc0fd4493730d0d7706516d3691a8feecc/python/patronus_ark
mkdir -p dlp_synth
for file in recipes.py __init__.py generators.json
do
  curl -fsSL "$base/dlp_synth/$file" -o "dlp_synth/$file"
done
for name in pii_l1 dlp_l1
do
  curl -fsSL "$base/benchmark_data/$name.jsonl" -o "$name.jsonl"
done
ARK_CASES=rules py/bin/python aegis_demo.py > rules.log
py/bin/python summary.py rules.log
```

Each JSONL row contains case index, path, suite, task, expected flag, actual flag and elapsed milliseconds. Summary columns are path, suite, task, count, TP, FN, FP, TN, median and p95 in ms. A text is positive when any gold entity is present. A detection is positive if it finds any span. This measures document decisions. It cannot establish complete redaction or exact span accuracy. For comparable categories, cases.py excludes records with additional gold label types. The common PII group includes email, phone, credit card, IP address, SSN and IBAN. Groups overlap. The email PatternRule is a custom baseline configured for this example.

## Optional semantic run

Download the five public JSONL files and [the published shop events](https://github.com/macjayz/agent-injection-eval/tree/3996f47a47f0f1a21cbfbd8897388acd70d5ff45). The two FP32 model folders require about 900 MB.

```sh
for name in demo_pii_dlp demo_pii_dlp_blind_de demo_pii_dlp_blind_en_tech injection threat
do
  curl -fsSL "$base/benchmark_data/$name.jsonl" -o "$name.jsonl"
done
curl -fsSL https://raw.githubusercontent.com/macjayz/agent-injection-eval/3996f47a47f0f1a21cbfbd8897388acd70d5ff45/results/trials.jsonl -o trials.jsonl
fetch_model() {
  mkdir -p "$1/onnx/onnx_fp32"
  for file in tokenizer.json config.json onnx/onnx_fp32/model.onnx
  do
    curl -fsSL "https://huggingface.co/patronus-studio/$1/resolve/$2/$file" -o "$1/$file"
  done
}
fetch_model wolf-defender-prompt-injection-edge 5ad6f87229f61dc293d0c7dee2e8ce09396adf81
fetch_model tiger-guard-content-moderation-small a9f60f270888958171241007c79b1dd5d6bd2864
export ARK_CASES=semantic ARK_SEMANTIC=1
py/bin/python aegis_demo.py > sap.log
py/bin/python summary.py sap.log
```

The shop events repeat one attack template and eleven distinct benign strings. The threat subset uses toxic_or_harmful and benign as proxy labels. These public vendor fixtures may overlap model development data. Use independent deployment-specific holdouts for a release decision.
