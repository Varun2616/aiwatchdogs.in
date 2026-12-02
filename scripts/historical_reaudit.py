"""Read-only replay of the historical UB1/P1 records for issue #47."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import csv
import hashlib
import json
from pathlib import Path
import time

import httpx

from aiwatchdogs.engines import union_budget as ub
from aiwatchdogs.engines.registry import run_engine

ROOT = Path(__file__).resolve().parents[1]
API = "https://aiwatchdogs.in/api/findings"
PROJECTS = {"P1": "police-finances", "UB1": "union-budget-unspent-funds"}
CONTROLS = {"ub-2023-24-d087-l17-02", "ub-2022-23-d028-l8-01",
            "ub-2021-22-d063-l3-02", "ub-2017-18-d099-s01"}


def write_json(path, value):
    path.write_bytes((json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"))


def fetch(url, **params):
    for attempt in range(3):
        try:
            response = httpx.get(url, params=params or None, timeout=45, follow_redirects=True)
            response.raise_for_status()
            return response.content
        except httpx.HTTPError:
            if attempt == 2:
                raise
            time.sleep(1 + attempt)


def catalogue(cache, code):
    path = cache / f"{code}-index.json"
    if path.exists():
        return json.loads(path.read_bytes())
    def page(offset):
        return json.loads(fetch(API, methodology=code, sort="oldest", limit=100, offset=offset))
    first = page(0)
    total = first["total"]
    rows = first["findings"]
    with ThreadPoolExecutor(4) as pool:
        for result in pool.map(page, range(100, total, 100)):
            if result["total"] != total:
                raise ValueError("Public catalogue changed during pagination. Retry in a new cache.")
            rows.extend(result["findings"])
    if len(rows) != total or len({r["id"] for r in rows}) != total:
        raise ValueError("Incomplete public catalogue")
    write_json(path, rows)
    return rows


def candidate(task):
    if task["id"] in CONTROLS:
        return True
    for line in task["payload"]["context"]["union_budget"]["lines"]:
        est, act = line["estimates"], line.get("actuals") or []
        if act and (len(est) > 1 or len(act) > 1):
            return True
        if any(ub.BOOK_ENTRY_RE.match(row["name"].split(" > ")[-1]) for row in est + act):
            return True
    return False


def project_tasks(code):
    project = json.loads((ROOT / "projects" / (PROJECTS[code] + ".json")).read_bytes())
    return [t for t in project["tasks"] if code == "P1" or "union_budget" in t["payload"].get("context", {})]


def sources(task):
    p = task["payload"]
    yield p["expected_sha256"], p["retrieval_url"]
    if p.get("secondary_url"):
        yield p["secondary_expected_sha256"], p["secondary_url"]


def get_pdf(cache, pin, url):
    path = cache / f"{pin}.pdf"
    raw = path.read_bytes() if path.exists() else fetch(url)
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError(f"SHA-256 mismatch for {url}")
    if not path.exists():
        path.write_bytes(raw)
    return raw


def prepare(cache):
    tasks = [t for t in project_tasks("UB1") if candidate(t)] + project_tasks("P1")
    write_json(cache / "tasks.json", sorted(t["id"] for t in tasks))
    documents = dict(source for t in tasks for source in sources(t))
    def retrieve(item):
        pin, url = item
        try:
            get_pdf(cache, pin, url)
        except (httpx.HTTPError, ValueError) as exc:
            return (pin, str(exc))
    with ThreadPoolExecutor(6) as pool:
        failures = [error for error in pool.map(retrieve, documents.items()) if error]
    if failures:
        raise SystemExit(f"Could not verify {len(failures)} source PDFs: {failures}")
    print(len(documents), "source pins checked", flush=True)


@lru_cache(maxsize=250)
def document_records(cache, pin, url, pages):
    import io
    from pypdf import PdfReader
    from aiwatchdogs.connectors.loader import _fast_scrub_records, _parse_pdf_bytes

    raw = get_pdf(cache, pin, url)
    if pages:
        # P1 addresses specific pages. Use the loader's PDF reader and page-level scrub.
        reader = PdfReader(io.BytesIO(raw), strict=False)
        records = [{"page": page, "raw_text": (reader.pages[page - 1].extract_text() or "").strip()}
                   for page in pages]
    else:
        records, _, _ = _parse_pdf_bytes(raw, url)
    return _fast_scrub_records(records)[0]


def replay(cache, version):
    import subprocess
    from aiwatchdogs.cli.runner import _build_task_context
    from aiwatchdogs.connectors.loader import _fast_scrub_records
    from aiwatchdogs.engines.registry import RULESET_VERSIONS

    expected = {"v1": V1, "v2": V2}[version]
    rev = subprocess.check_output(["git", "-C", str(Path(ub.__file__).parent), "rev-parse", "HEAD"], text=True).strip()
    if rev != expected or not all(RULESET_VERSIONS[c].endswith(version) for c in PROJECTS):
        raise ValueError(f"Set PYTHONPATH to the {expected} checkout's src directory")
    selected = set(json.loads((cache / "tasks.json").read_bytes()))
    out = cache / rev
    out.mkdir(exist_ok=True)
    failures = []
    for code in PROJECTS:
        for t in project_tasks(code):
            if t["id"] not in selected:
                continue
            path = out / (t["id"] + ".json")
            if path.exists():
                continue
            p = t["payload"]
            pages = ()
            if code == "P1":
                pages = tuple(sorted({part["page"] for line in p["context"]["budget_lines"]
                                      for part in (line.get("parts") or [line])}))
            try:
                records = []
                for i, (pin, url) in enumerate(sources(t)):
                    part = document_records(cache, pin, url, pages)
                    if i:
                        # The CLI scrubs secondary pages on load and again after combining.
                        part = _fast_scrub_records(part)[0]
                    role = "secondary" if i else "primary"
                    records.extend({**r, "document": role} for r in part)
                ctx = _build_task_context(p)
                run = run_engine(code, records, ctx)
                if code == "UB1":
                    readings = ub.run_ub1_union_budget_lines(records, ctx)[4]["readings"]
                else:
                    readings = []
                write_json(path, {"readings": readings, "audited_inr": run.monetary_audited_inr,
                                  "unevaluable": run.unevaluable_count,
                                  "leads": [lead.model_dump(mode="json") for lead in run.leads]})
            except (ValueError, httpx.HTTPError, OSError) as exc:
                failures.append((t["id"], str(exc)))
                print(t["id"], exc, flush=True)
        print(version, code, len(list(out.glob("*.json"))), "task results cached", flush=True)
    if failures:
        raise SystemExit(f"{len(failures)} tasks could not be replayed. Retry after restoring their pinned inputs.")


V1 = "7599589db746e85a93ecd7ffd090bf9fc5960cd8"
V2 = "45343313f442fb11b36411dba82e4065e3c94aa4"
REPORT = ROOT / "audits" / "2026-12-02-ub1-p1"


def compact(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def write_lines(path, rows):
    path.write_bytes("".join(compact(row) + "\n" for row in rows).encode("utf-8"))


def printed_lines(citations):
    return [(c.get("sha256"), c.get("page"), c.get("printed_line")) for c in citations]


def digest(value):
    return hashlib.sha256(compact(value).encode("utf-8")).hexdigest()


def snapshot(cache, dest):
    selected = set(json.loads((cache / "tasks.json").read_bytes()))
    details = cache / "detail"
    details.mkdir(exist_ok=True)
    public = []
    inventory = {}
    for code in PROJECTS:
        rows = catalogue(cache, code)
        tasks = {t["id"]: t for t in project_tasks(code)}
        inventory[code] = {"public": len(rows), "ids_sha256": digest(sorted(r["id"] for r in rows)),
                           "rulesets": dict(Counter(r["ruleset_version"] for r in rows)),
                           "status": dict(Counter(r["status"] for r in rows)),
                           "with_corrections": sum(bool(r["correction_count"]) for r in rows)}
        unmatched = 0
        for row in rows:
            task_id = row["task_id"].removeprefix("prj-")
            task = tasks.get(task_id)
            if task is None:
                unmatched += 1
                continue
            p = task["payload"]
            if (row["artifact_sha256"], row["secondary_sha256"]) != (
                p["expected_sha256"], p.get("secondary_expected_sha256")
            ):
                raise ValueError(f"Public source pins differ: {row['id']}")
            if task_id not in selected:
                continue
            old = {key: row[key] for key in (
                "id", "task_id", "title", "fiscal_year", "rule_triggered", "anomaly_metrics",
                "monetary_exposure_inr", "source_locator", "ruleset_version", "as_of_date",
            )}
            if code == "P1":
                path = details / (row["id"] + ".json")
                if not path.exists():
                    path.write_bytes(fetch(API + "/" + row["id"]))
                detail = json.loads(path.read_bytes())
                if detail["id"] != row["id"] or detail["anomaly_metrics"] != old["anomaly_metrics"]:
                    raise ValueError(f"Detail changed: {row['id']}")
                printed = printed_lines(detail["citations"])
                old["printed_lines_sha256"] = digest(printed)
                old["redacted_lines"] = [line for _, _, line in printed if line and "[REDACTED" in line]
            public.append(old)
        if unmatched:
            inventory[code]["unmatched_task_findings"] = unmatched
    dest.mkdir(parents=True, exist_ok=True)
    write_json(dest / "inventory.json", inventory)
    write_lines(dest / "published.jsonl", sorted(public, key=lambda r: (r["task_id"], r["id"])))


def signal_key(row):
    return row["anomaly_metrics"]["line_key"], row["rule_triggered"], row["fiscal_year"]


def indexed(rows):
    result = {signal_key(r): r for r in rows}
    if len(result) != len(rows):
        raise ValueError("Ambiguous task/line/rule/year join")
    return result


def figures(row):
    if row is None:
        return None
    return {"metrics": row["anomaly_metrics"], "exposure_inr": row["monetary_exposure_inr"]}


def comparable(row):
    # Number of included rows is scope evidence, not a financial change.
    fields = figures(row)
    if fields:
        fields["metrics"] = {k: v for k, v in fields["metrics"].items() if k != "rows_added"}
    return fields


def result_rows(code, task, published, v1, v2):
    old = indexed(published)
    before, after = indexed(v1["leads"]), indexed(v2["leads"])
    readings = {r["key"]: r for r in v2["readings"]}
    specs = {line["key"]: line for line in task["payload"]["context"].get("union_budget", {}).get("lines", [])}
    for key in sorted(before.keys() | after.keys() | old.keys()):
        public, prior, new = old.get(key), before.get(key), after.get(key)
        why = None
        read = readings.get(key[0], {})
        if public and comparable(public) != comparable(prior):
            kind = "published_v1_mismatch"
        elif public and not new:
            kind = "unevaluable" if read.get("status") == "unevaluable" else "below_threshold"
            why = read.get("reason")
        elif public and comparable(public) != comparable(new):
            kind = "revise_figures"
        elif not public and new:
            kind = "publication_gap" if prior else "new_v2_signal"
        elif not public:
            continue
        elif code == "P1" and public["printed_lines_sha256"] != digest(printed_lines(new["citations"])):
            kind = "citation_difference"
        elif public["anomaly_metrics"] != new["anomaly_metrics"]:
            kind = "revise_scope"
        elif new["title"] != public["title"] and "(budget lines " in new["title"]:
            kind = "scope_title"
        elif (task["id"] in CONTROLS or "National Ganga Plan" in public["title"]
              or (code == "P1" and len(v1["leads"]) == 8)):
            kind = "control"
        else:
            continue
        evidence_lead = new or prior or {}
        source_pages = sorted({(c["sha256"], c["page"]) for c in evidence_lead.get("citations", [])})
        yield {
            "action": kind, "finding_id": public["id"] if public else None, "task_id": "prj-" + task["id"],
            "line": key[0], "rule": key[1], "fiscal_year": key[2], "title": (new or public or prior)["title"],
            "published": figures(public), "v2": figures(new), "v2_reading": read or None, "reason": why,
            "excluded_rows": {side: [r for r in specs.get(key[0], {}).get(side) or []
                                      if ub.BOOK_ENTRY_RE.match(r["name"].split(" > ")[-1])]
                              for side in ("estimates", "actuals")} if code == "UB1" else {},
            "pages_by_sha256": source_pages, "source_urls": {s: u for s, u in sources(task)} |
                {c["sha256"]: c["source_url"] for c in evidence_lead.get("citations", [])},
        }


@lru_cache(maxsize=32)
def statement_lines(cache, pin, url):
    pages = {r["page"]: r["raw_text"] for r in document_records(cache, pin, url, ())}
    return {r.number: r for r in ub.numbered_lines(ub.parse_statement(pages))}


def renamed_components(cache, task, readings, published):
    """Describe the common-BE pairs on lines that the merged engine successfully evaluated."""
    read = {r["key"] for r in readings if r["status"] == "read"}
    pins = list(sources(task))
    for spec in task["payload"]["context"]["union_budget"]["lines"]:
        if spec["key"] not in read or not spec.get("actuals"):
            continue
        sides = [[r for r in spec[side] if not ub.BOOK_ENTRY_RE.match(r["name"].split(" > ")[-1])]
                 for side in ("estimates", "actuals")]
        names = [Counter(ub.normalise_name(r["name"].split(" > ")[-1]) for r in side) for side in sides]
        if max(map(len, sides)) <= 1 or not names[0] - names[1]:
            continue
        estimates, actuals = [[statement_lines(cache, *pin)[r["number"]] for r in locators]
                              for pin, locators in zip(pins, sides, strict=True)]
        unpaired = []
        for est in estimates:
            if (est.values[ub.COL_BUDGET_PREV] or 0) <= 0:
                continue
            matched = next((a for a in actuals if ub.normalise_name(a.name) == ub.normalise_name(est.name)), None)
            if matched:
                actuals.remove(matched)
            else:
                unpaired.append(est)
        for est in unpaired:
            common = est.values[ub.COL_BUDGET]
            matched = next((a for a in actuals if common and common > 0 and a.values[ub.COL_BUDGET_PREV] is not None
                            and abs(a.values[ub.COL_BUDGET_PREV] - common) <= 0.01), None)
            if not matched:
                raise ValueError(f"Could not explain evaluated rename {task['id']} {est.number}")
            actuals.remove(matched)
            ids = [r["id"] for r in published if r["anomaly_metrics"]["line_key"] == spec["key"]]
            yield {"task_id": "prj-" + task["id"], "finding_ids": ids, "line": spec["key"],
                   "common_be_crore": common, "actuals_document_be_crore": matched.values[ub.COL_BUDGET_PREV],
                   "estimates": [est.number, est.name, est.page, *pins[0]],
                   "actuals": [matched.number, matched.name, matched.page, *pins[1]]}


def compare(cache, dest, baseline):
    selected = set(json.loads((cache / "tasks.json").read_bytes()))
    baseline_rows = defaultdict(list)
    for line in (baseline / "published.jsonl").read_bytes().splitlines():
        r = json.loads(line)
        baseline_rows[r["task_id"]].append(r)
    summary, manifest, renames, changed_readings = [], [], [], []
    for code in PROJECTS:
        for t in project_tasks(code):
            if t["id"] not in selected:
                continue
            task_id = "prj-" + t["id"]
            runs = [json.loads((cache / rev / (t["id"] + ".json")).read_bytes()) for rev in (V1, V2)]
            pub = baseline_rows[task_id]
            changes = list(result_rows(code, t, pub, *runs))
            manifest.extend(changes)
            if code == "UB1":
                renames.extend(renamed_components(cache, t, runs[1]["readings"], pub))
            row = {"methodology": code, "task_id": task_id, "published": len(pub)}
            for tag, run in zip(("v1", "v2"), runs, strict=True):
                row[tag + "_signals"] = len(run["leads"])
                row[tag + "_audited_crore"] = round(run["audited_inr"] / 1e7, 6)
                row[tag + "_unevaluable"] = run["unevaluable"]
            actions = {r["action"] for r in changes} - {"control"}
            if row["v1_audited_crore"] != row["v2_audited_crore"]:
                actions.add("revise_task_total")
            previous = {r["key"]: r for r in runs[0]["readings"]}
            for reading in runs[1]["readings"]:
                key = reading["key"]
                if previous[key] != reading:
                    ids = sorted(r["id"] for r in pub if r["anomaly_metrics"]["line_key"] == key)
                    changed_readings.append({"task_id": task_id, "line": key, "finding_ids": ids,
                                             "v1": previous[key], "v2": reading})
                    if not ids:
                        actions.add("revise_unpublished_reading")
            row["follow_up"] = "|".join(sorted(actions))
            summary.append(row)
    if len(selected) != len(summary):
        raise ValueError("Incomplete task selection")
    dest.mkdir(parents=True, exist_ok=True)
    manifest.sort(key=lambda r: (r["task_id"], r["line"], r["rule"], r["fiscal_year"]))
    write_lines(dest / "manifest.jsonl", manifest)
    write_lines(dest / "renames.jsonl", sorted(renames, key=lambda r: (r["task_id"], r["estimates"][0])))
    write_lines(dest / "readings.jsonl", sorted(changed_readings, key=lambda r: (r["task_id"], r["line"])))
    with (dest / "tasks.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, summary[0], lineterminator="\n")
        writer.writeheader()
        writer.writerows(sorted(summary, key=lambda r: r["task_id"]))
    financial = []
    for r in manifest:
        if r["action"] not in {"revise_figures", "below_threshold", "unevaluable"}:
            continue
        entry = {k: r[k] for k in ("finding_id", "task_id", "line", "fiscal_year", "action")}
        old = r["published"]["metrics"]
        v2_metrics = r["v2_reading"] or (r["v2"]["metrics"] if r["v2"] else {})
        for tag, metrics in (("published", old), ("v2", v2_metrics)):
            for metric in ("budget_estimate", "revised_estimate", "actual"):
                entry[f"{tag}_{metric}_crore"] = metrics.get(metric)
            keys = ("unspent", "unspent_pct") if "unspent" in old else ("revised_cut", "revised_cut_pct")
            entry[tag + "_gap_crore"], entry[tag + "_gap_pct"] = (metrics.get(k) for k in keys)
        entry["reason"] = r["reason"]
        financial.append(entry)
    if financial:
        with (dest / "financial_changes.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, financial[0], lineterminator="\n")
            writer.writeheader()
            writer.writerows(financial)
    print(Counter(r["action"] for r in manifest))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", required=True, type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--prepare", action="store_true")
    mode.add_argument("--replay", choices=("v1", "v2"))
    mode.add_argument("--snapshot", action="store_true")
    mode.add_argument("--compare", action="store_true")
    parser.add_argument("--output", type=Path, default=REPORT)
    parser.add_argument("--baseline", type=Path, default=REPORT)
    args = parser.parse_args()
    args.cache.mkdir(parents=True, exist_ok=True)
    if args.prepare:
        prepare(args.cache)
    elif args.replay:
        replay(args.cache, args.replay)
    elif args.snapshot:
        snapshot(args.cache, args.output)
    elif args.compare:
        compare(args.cache, args.output, args.baseline)
    else:
        for code in PROJECTS:
            rows = catalogue(args.cache, code)
            print(code, len(rows), Counter(r["ruleset_version"] for r in rows))


if __name__ == "__main__":
    main()
