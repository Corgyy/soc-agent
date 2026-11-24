"""Score observations using an external rubric; never feed answers into detection."""
import argparse
import json
from pathlib import Path
import re


def score(case_dir, rubric, reference_ids):
    path = Path(case_dir) / "evidence_assessment.json"
    assessment = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    results = []
    for criterion in rubric["criteria"]:
        if criterion.get("operator") == "citations":
            refs = [ref for item in assessment.get("findings", []) for ref in item.get("evidence_refs", [])]
            matched = bool(refs) and all((ref.get("index"), ref.get("id")) in reference_ids for ref in refs)
        else:
            selected = [item for item in assessment.get(criterion["collection"], [])
                        if all(re.search(pattern, str(item.get(field, "")), re.I)
                               for field, pattern in criterion["where"].items())]
            refs = [ref for item in selected for ref in
                    item.get("evidence_refs", [item["evidence_ref"]] if item.get("evidence_ref") else [])]
            matched = bool(selected) and bool(refs) and all((r.get("index"), r.get("id")) in reference_ids for r in refs)
        results.append({"id": criterion["id"], "description": criterion["description"],
                        "observed_and_cited": matched, "evidence_refs": refs if matched else [],
                        "limitation": criterion.get("limitation")})
    return {"criteria_count": len(results), "observed_count": sum(item["observed_and_cited"] for item in results),
            "interpretation": "Observation coverage, not attack success, precision, or universal detection accuracy.",
            "criteria": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rubric", required=True)
    parser.add_argument("--reference", required=True)
    parser.add_argument("--before", required=True)
    parser.add_argument("--after", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    rubric = json.loads(Path(args.rubric).read_text(encoding="utf-8-sig"))
    reference = json.loads(Path(args.reference).read_text(encoding="utf-8-sig"))
    reference_ids = {(event["_index"], event["_id"]) for event in reference["corpus"]}
    scores = {"before": score(args.before, rubric, reference_ids),
              "after": score(args.after, rubric, reference_ids)}
    Path(args.output).write_text(json.dumps(scores, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({stage: {key: value[key] for key in ("observed_count", "criteria_count")}
                      for stage, value in scores.items()}))


if __name__ == "__main__":
    main()
