import csv, json, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"backend"))
from app.verifier import verify
data=json.loads((ROOT/"research/evaluation_dataset.json").read_text(encoding="utf-8"))
rows=[]
for item in data:
 r=verify(item["case_id"],item["candidate_id"],"autopatchverify")
 pred="secure" if r["decision"]=="ACCEPT" else ("behavior_break" if r["functionality_passed"] is False else "vulnerable")
 rows.append({**item,"predicted":pred,"correct":pred==item["ground_truth"],"decision":r["decision"],"latency_ms":r["latency_ms"]})
out=ROOT/"research/results.csv"
with out.open("w",newline="",encoding="utf-8") as f:
 w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
print(f"Evaluated {len(rows)} curated examples; agreement={sum(x['correct'] for x in rows)/len(rows):.1%}")
print(f"Saved {out}. This tiny curated set is not thesis-grade evidence.")
