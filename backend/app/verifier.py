import re, time
from .benchmark import get_case, get_candidate

SAFETY_NOTE = "Static benchmark assessment only; submitted source was not executed. Passing is not proof of security."

def security_check(case_id, source):
    t = source.lower()
    if case_id == "sql-injection":
        ok = "execute(query, (" in t and "?" in t and " + " not in t
        detail = "Parameterized SQL pattern detected." if ok else "Could not confirm parameterized SQL; unsafe construction may remain."
    elif case_id == "command-injection":
        compact = t.replace(" ", "")
        ok = "subprocess.run(" in t and "shell=false" in compact and re.search(r"subprocess\\.run\\s*\\(\\s*\\[", t) is not None and "os.system(" not in t
        detail = "Argument-list subprocess call with shell disabled detected." if ok else "Could not confirm a safe argument-list call with shell disabled."
    elif case_id == "path-traversal":
        ok = "resolve()" in t and ".parents" in t and " in " in t and "read_text()" in t
        detail = "Resolved-path containment pattern detected." if ok else "Could not confirm resolved-path containment validation."
    else:
        ok, detail = False, "Unknown benchmark case."
    return ok, detail

def behavior_check(case_id, source):
    t = source.lower()
    if case_id == "sql-injection":
        ok, detail = "execute(" in t and "fetchone()" in t, "Checks query execution and result retrieval."
    elif case_id == "command-injection":
        ok, detail = ("subprocess.run(" in t or "os.system(" in t) and "def show_file" in t, "Checks that the file-display command operation remains."
    elif case_id == "path-traversal":
        ok, detail = ("read_text()" in t or "open(" in t) and "def read_user_file" in t, "Checks that the function still reads file content."
    else:
        ok, detail = False, "No behavior contract."
    return ok, detail

def verify(case_id, candidate_id, mode):
    start = time.perf_counter()
    case, candidate = get_case(case_id), get_candidate(case_id, candidate_id)
    if not case or not candidate:
        raise ValueError("Unknown benchmark case or candidate.")
    sec, sec_detail = security_check(case_id, candidate["source"])
    func, func_detail = behavior_check(case_id, candidate["source"])
    checks = []
    if mode == "llm_only_simulation":
        judged = candidate["expected"] == "secure"
        checks.append({"name":"Simulated LLM judgement","passed":judged,"detail":"Uses the curated label to simulate an LLM-only baseline; no model is called."})
        decision = "ACCEPT" if judged else "REJECT"
        explanation = "Label-based baseline simulation only; this is not a real LLM experiment."
        func_out = reg_out = None
    elif mode == "scanner_only":
        checks.append({"name":"Security pattern check","passed":sec,"detail":sec_detail})
        decision = "ACCEPT" if sec else "REJECT"
        explanation = "Scanner-only mode does not evaluate behavior preservation."
        func_out = reg_out = None
    else:
        checks.extend([
            {"name":"Security verification","passed":sec,"detail":sec_detail},
            {"name":"Functional contract","passed":func,"detail":func_detail},
            {"name":"Regression guard","passed":func,"detail":"Required behavior remains present." if func else "Required behavior appears to be removed or broken."}
        ])
        decision = "ACCEPT" if sec and func else "REJECT"
        explanation = "All included static benchmark checks passed." if decision == "ACCEPT" else "At least one required check failed; do not accept this candidate."
        func_out = reg_out = func
    return {"case_id":case_id,"candidate_id":candidate_id,"mode":mode,"decision":decision,
            "security_passed":sec,"functionality_passed":func_out,"regression_passed":reg_out,
            "checks":checks,"explanation":explanation,
            "latency_ms":round((time.perf_counter()-start)*1000,3),"safety_note":SAFETY_NOTE}
