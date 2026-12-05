"""Narrow reference matcher, not a Sigma backend. Requires PyYAML."""
import json
import re
from pathlib import Path
import yaml

root = Path(__file__).resolve().parents[1]
rule = yaml.safe_load((root / "detections/windows/DET-WIN-001.yml").read_text(encoding="utf-8"))
d = rule["detection"]
expected_fields = {
    "selection_image_path": "Image|endswith",
    "selection_image_name": "Image",
    "selection_hidden": "CommandLine|re|i",
}
expected_condition = "(selection_image_path or selection_image_name) and selection_hidden"
if set(d) != {*expected_fields, "condition"} or d["condition"] != expected_condition:
    raise ValueError("Unsupported detection structure or condition")

for selection, field in expected_fields.items():
    if not isinstance(d[selection], dict) or set(d[selection]) != {field}:
        raise ValueError(f"{selection}: expected exactly one field, {field}")

for selection in ("selection_image_path", "selection_image_name"):
    values = d[selection][expected_fields[selection]]
    if not isinstance(values, list) or not values or any(
        not isinstance(value, str) or not value or {"*", "?"}.intersection(value)
        for value in values
    ):
        raise ValueError(f"{selection}: expected a non-empty list of literal image strings")

pattern = re.compile(d["selection_hidden"]["CommandLine|re|i"], re.IGNORECASE)
suffixes = tuple(x.lower() for x in d["selection_image_path"]["Image|endswith"])
names = {x.lower() for x in d["selection_image_name"]["Image"]}
counts = {}
case_ids = set()
for group in ("positive", "negative", "boundary"):
    cases = json.loads((root / f"tests/{group}/DET-WIN-001.json").read_text(encoding="utf-8"))
    if not cases:
        raise ValueError(f"{group}: expected at least one fixture")
    for case in cases:
        case_id = case["case_id"]
        if case_id in case_ids or type(case["expected_match"]) is not bool:
            raise ValueError(f"{case_id}: expected a unique ID and a Boolean outcome")
        case_ids.add(case_id)
        event = case["event"]
        image, command = event.get("Image"), event.get("CommandLine")
        actual = (isinstance(image, str) and isinstance(command, str)
                  and (image.lower() in names or image.lower().endswith(suffixes))
                  and bool(pattern.search(command)))
        if actual != case["expected_match"]:
            raise AssertionError(f"{case['case_id']}: expected {case['expected_match']}, got {actual}")
    counts[group] = len(cases)
    print(f"{group}: {counts[group]}/{counts[group]} passed")
print(f"{sum(counts.values())} reference fixture checks passed; no native Sigma backend tested.")
