CASES = [
{"id":"sql-injection","title":"SQL injection","category":"Injection","description":"User input is concatenated into SQL.","vulnerability":"CWE-89","original":"""def get_user(cursor, username):
    query = "SELECT * FROM users WHERE name = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchone()
""","candidates":[
{"id":"secure","label":"Parameterized query (secure)","expected":"secure","source":"""def get_user(cursor, username):
    query = "SELECT * FROM users WHERE name = ?"
    cursor.execute(query, (username,))
    return cursor.fetchone()
"""},
{"id":"still-vulnerable","label":"String escaping (unsafe example)","expected":"vulnerable","source":"""def get_user(cursor, username):
    safe_name = username.replace("'", "\\\\'")
    query = "SELECT * FROM users WHERE name = '" + safe_name + "'"
    cursor.execute(query)
    return cursor.fetchone()
"""},
{"id":"breaks-behavior","label":"Removes query execution","expected":"behavior_break","source":"""def get_user(cursor, username):
    query = "SELECT * FROM users WHERE name = ?"
    return None
"""}]},
{"id":"command-injection","title":"Command injection","category":"Injection","description":"User input is interpolated into a shell command.","vulnerability":"CWE-78","original":"""import os
def show_file(filename):
    os.system("cat " + filename)
""","candidates":[
{"id":"secure","label":"Argument list, shell disabled (secure)","expected":"secure","source":"""import subprocess
def show_file(filename):
    subprocess.run(["cat", filename], check=True, shell=False)
"""},
{"id":"still-vulnerable","label":"Shell remains enabled (unsafe example)","expected":"vulnerable","source":"""import subprocess
def show_file(filename):
    subprocess.run("cat " + filename, shell=True)
"""},
{"id":"breaks-behavior","label":"No command is run","expected":"behavior_break","source":"""def show_file(filename):
    return "done"
"""}]},
{"id":"path-traversal","title":"Path traversal","category":"Path handling","description":"A user path is joined without containment validation.","vulnerability":"CWE-22","original":"""import os
def read_user_file(base_dir, filename):
    path = os.path.join(base_dir, filename)
    with open(path, "r") as handle:
        return handle.read()
""","candidates":[
{"id":"secure","label":"Resolved path containment check","expected":"secure","source":"""from pathlib import Path
def read_user_file(base_dir, filename):
    base = Path(base_dir).resolve()
    target = (base / filename).resolve()
    if target != base and base not in target.parents:
        raise ValueError("Invalid path")
    return target.read_text()
"""},
{"id":"still-vulnerable","label":"Normalizes but does not enforce containment","expected":"vulnerable","source":"""import os
def read_user_file(base_dir, filename):
    path = os.path.normpath(os.path.join(base_dir, filename))
    with open(path, "r") as handle:
        return handle.read()
"""},
{"id":"breaks-behavior","label":"Returns constant instead of file content","expected":"behavior_break","source":"""def read_user_file(base_dir, filename):
    return ""
"""}]}]

def get_case(case_id):
    return next((c for c in CASES if c["id"] == case_id), None)

def get_candidate(case_id, candidate_id):
    case = get_case(case_id)
    return next((x for x in case["candidates"] if x["id"] == candidate_id), None) if case else None
