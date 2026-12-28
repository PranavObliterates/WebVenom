"""Independent positive, negative, and ambiguous project-flow controls."""
from security_scanner.core.source_scan import scan_source


def write(root, name, code):
    (root / name).write_text(code, encoding="utf-8")


def traces(root):
    return [finding for finding in scan_source(str(root)).findings
            if finding.rule_id == "WV-FLOW-SQL-001"]


def test_explicit_cross_file_sql_chain(tmp_path):
    write(tmp_path, "routes.py", 'from service import lookup as find\ndef view():\n    value = request.args.get("q")\n    return find(value)\n')
    write(tmp_path, "service.py", 'from storage import query\ndef lookup(value):\n    return query(value.strip())\n')
    write(tmp_path, "storage.py", 'def query(value):\n    cursor.execute(f"SELECT * FROM t WHERE x={value}")\n')
    findings = traces(tmp_path)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.line == 2 and finding.file.endswith("storage.py")
    assert all(part in finding.explanation for part in ("routes.py:3", "routes.py:4", "service.py:3", "storage.py:2"))
    assert finding.status == "potential"


def test_clean_call_and_parameterized_query_are_not_cross_file_findings(tmp_path):
    write(tmp_path, "routes.py", 'from storage import query\ndef view():\n    ignored = request.args.get("q")\n    return query("constant")\n')
    write(tmp_path, "storage.py", 'def query(value):\n    cursor.execute(f"SELECT * FROM t WHERE x={value}")\n')
    assert not traces(tmp_path)
    write(tmp_path, "routes.py", 'from storage import query\ndef view():\n    return query(request.args.get("q"))\n')
    write(tmp_path, "storage.py", 'def query(value):\n    cursor.execute("SELECT * FROM t WHERE x=?", (value,))\n')
    assert not traces(tmp_path)


def test_shadowed_import_does_not_resolve(tmp_path):
    write(tmp_path, "routes.py", 'from storage import query\ndef view():\n    query = other\n    return query(request.args.get("q"))\n')
    write(tmp_path, "storage.py", 'def query(value):\n    cursor.execute(f"SELECT * FROM t WHERE x={value}")\n')
    assert not traces(tmp_path)


def test_branch_and_return_flow(tmp_path):
    write(tmp_path, "routes.py", 'from storage import query\ndef view(flag):\n    if flag:\n        q = request.args.get("q")\n    else:\n        q = "safe"\n    return query(q)\n')
    write(tmp_path, "storage.py", 'def query(value):\n    cursor.execute(f"SELECT * FROM t WHERE x={value}")\n')
    assert len(traces(tmp_path)) == 1
