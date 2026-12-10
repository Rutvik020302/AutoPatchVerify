from app.verifier import verify

def test_secure_sql_passes():
    r = verify("sql-injection","secure","autopatchverify")
    assert r["decision"] == "ACCEPT" and r["security_passed"] and r["functionality_passed"]

def test_unsafe_sql_rejected():
    r = verify("sql-injection","still-vulnerable","autopatchverify")
    assert r["decision"] == "REJECT" and not r["security_passed"]

def test_behavior_break_rejected():
    r = verify("sql-injection","breaks-behavior","autopatchverify")
    assert r["decision"] == "REJECT" and r["functionality_passed"] is False

def test_scanner_does_not_claim_functional_test():
    r = verify("command-injection","secure","scanner_only")
    assert r["functionality_passed"] is None
