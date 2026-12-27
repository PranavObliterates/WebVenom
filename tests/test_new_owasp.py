"""Tests for newly added OWASP Top 10 analyzers."""
from security_scanner.analyzers.a03_command_injection import CommandInjectionAnalyzer
from security_scanner.analyzers.a01_path_traversal import PathTraversalAnalyzer
from security_scanner.analyzers.a10_server_side_request_forgery import SSRFAnalyzer
from security_scanner.analyzers.a02_weak_cryptography import WeakCryptoAnalyzer
from security_scanner.analyzers.a01_open_redirect import OpenRedirectAnalyzer
from security_scanner.analyzers.a03_sql_injection import SQLInjectionAnalyzer
from security_scanner.analyzers.a03_cross_site_scripting import XSSAnalyzer
from security_scanner.analyzers.a03_server_side_template_injection import SSTIAnalyzer
from security_scanner.analyzers.a08_insecure_deserialization import DeserializationAnalyzer
from security_scanner.models.finding import VulnerabilityType
from webvenom.cli import load_app_from_path


def test_command_injection_detected():
    code = '''
cmd = request.args.get("ip")
os.system(f"ping -c 1 {cmd}")
'''
    analyzer = CommandInjectionAnalyzer("/ping", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.COMMAND_INJECTION


def test_command_injection_safe_not_flagged():
    code = '''
subprocess.run(["ls", "-la"], shell=False)
'''
    analyzer = CommandInjectionAnalyzer("/list", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 0


def test_path_traversal_detected():
    code = '''
file_name = request.args.get("file")
with open(f"uploads/{file_name}", "r") as f:
    content = f.read()
'''
    analyzer = PathTraversalAnalyzer("/download", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.PATH_TRAVERSAL


def test_ssrf_detected():
    code = '''
webhook_url = request.args.get("url")
requests.get(webhook_url)
'''
    analyzer = SSRFAnalyzer("/webhook", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.SSRF


def test_weak_crypto_detected():
    code = '''
import hashlib
hashed = hashlib.md5(password.encode()).hexdigest()
'''
    analyzer = WeakCryptoAnalyzer("/hash", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.WEAK_CRYPTO


def test_open_redirect_detected():
    code = '''
next_url = request.args.get("next")
return redirect(next_url)
'''
    analyzer = OpenRedirectAnalyzer("/login", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.OPEN_REDIRECT


def test_ssrf_dict_get_not_flagged():
    """Ensure regular dict.get() calls with user-controlled keys do NOT trigger SSRF."""
    code = '''
key = request.args.get("key")
item = lookup_dict.get(key)
'''
    analyzer = SSRFAnalyzer("/lookup", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 0


def test_ssrf_url_concat_detected():
    """Ensure URL concatenation passed to requests.get triggers SSRF."""
    code = '''
target = request.args.get("target")
requests.get("https://" + target)
'''
    analyzer = SSRFAnalyzer("/proxy", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.SSRF


def test_path_traversal_os_path_join_detected():
    """Ensure os.path.join with user input in open() triggers PATH_TRAVERSAL."""
    code = '''
filename = request.args.get("file")
with open(os.path.join("/var/data", filename)) as f:
    data = f.read()
'''
    analyzer = PathTraversalAnalyzer("/read", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.PATH_TRAVERSAL


def test_path_traversal_secure_filename_not_flagged():
    """Ensure secure_filename() sanitization is recognized as safe."""
    code = '''
from werkzeug.utils import secure_filename
filename = request.args.get("file")
safe_name = secure_filename(filename)
with open(os.path.join("/var/data", safe_name)) as f:
    data = f.read()
'''
    analyzer = PathTraversalAnalyzer("/read", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 0


def test_command_injection_indirect_variable_detected():
    """Ensure building command strings in a variable before execution is detected."""
    code = '''
host = request.args.get("host")
command = f"ping -c 1 {host}"
os.system(command)
'''
    analyzer = CommandInjectionAnalyzer("/ping", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.COMMAND_INJECTION


def test_command_injection_percent_format_detected():
    """Ensure % formatting in shell command is detected."""
    code = '''
host = request.args.get("host")
os.system("ping -c 1 %s" % host)
'''
    analyzer = CommandInjectionAnalyzer("/ping", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.COMMAND_INJECTION


def test_weak_crypto_hashlib_new_detected():
    """Ensure hashlib.new('md5') is detected."""
    code = '''
import hashlib
h = hashlib.new("md5")
'''
    analyzer = WeakCryptoAnalyzer("/hash", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.WEAK_CRYPTO


def test_command_injection_direct_call_detected():
    """Ensure direct request.args.get() passed to os.system is detected."""
    code = '''
os.system(request.args.get("cmd"))
'''
    analyzer = CommandInjectionAnalyzer("/run", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.COMMAND_INJECTION


def test_command_injection_method_transformation_detected():
    """Ensure method chaining (e.g. .strip()) retains taint."""
    code = '''
user_input = request.args.get("ip")
cleaned = user_input.strip()
os.system(cleaned)
'''
    analyzer = CommandInjectionAnalyzer("/ping", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.COMMAND_INJECTION


def test_command_injection_dict_wrapping_detected():
    """Ensure tainted variables inside dictionaries propagate taint."""
    code = '''
user_input = request.args.get("ip")
data = {"target": user_input}
cmd = data["target"]
os.system(cmd)
'''
    analyzer = CommandInjectionAnalyzer("/ping", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.COMMAND_INJECTION


def test_path_traversal_direct_call_detected():
    """Ensure direct open(request.args.get('file')) is detected."""
    code = '''
with open(request.args.get("file")) as f:
    data = f.read()
'''
    analyzer = PathTraversalAnalyzer("/read", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.PATH_TRAVERSAL


def test_path_traversal_stripped_var_detected():
    """Ensure stripped filename retains path traversal taint."""
    code = '''
user_input = request.args.get("file")
filename = user_input.strip()
with open(filename) as f:
    data = f.read()
'''
    analyzer = PathTraversalAnalyzer("/read", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.PATH_TRAVERSAL


def test_ssrf_intermediate_variable_detected():
    """Ensure intermediate f-string or concat URL assignment triggers SSRF."""
    code = '''
target = request.args.get("target")
url = f"https://{target}"
requests.get(url)
'''
    analyzer = SSRFAnalyzer("/proxy", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.SSRF


def test_ssrf_direct_call_detected():
    """Ensure direct requests.get(request.args.get('url')) triggers SSRF."""
    code = '''
requests.get(request.args.get("url"))
'''
    analyzer = SSRFAnalyzer("/proxy", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.SSRF


def test_open_redirect_subscript_detected():
    """Ensure redirect(request.args['next']) triggers OPEN_REDIRECT."""
    code = '''
return redirect(request.args["next"])
'''
    analyzer = OpenRedirectAnalyzer("/redirect", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.OPEN_REDIRECT


def test_open_redirect_safe_url_for_not_flagged():
    """Ensure redirect(url_for('login')) is not flagged as open redirect."""
    code = '''
return redirect(url_for("login"))
'''
    analyzer = OpenRedirectAnalyzer("/redirect", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 0


def test_sqli_subscript_detected():
    """Ensure SQL injection with request subscript in f-string is detected."""
    code = '''
query = f"SELECT * FROM users WHERE id = {request.args['id']}"
'''
    analyzer = SQLInjectionAnalyzer("/user", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.SQL_INJECTION


def test_sqli_binop_call_detected():
    """Ensure SQL injection via string concatenation with request call is detected."""
    code = '''
query = "SELECT * FROM users WHERE id = " + request.args.get("id")
'''
    analyzer = SQLInjectionAnalyzer("/user", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.SQL_INJECTION


def test_sqli_binop_subscript_detected():
    """Ensure SQL injection via string concatenation with subscript is detected."""
    code = '''
query = "SELECT * FROM users WHERE id = " + request.args["id"]
'''
    analyzer = SQLInjectionAnalyzer("/user", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.SQL_INJECTION


def test_sqli_method_chaining_detected():
    """Ensure SQL injection with chained string methods is detected."""
    code = '''
user_id = request.args.get("id")
cleaned = user_id.strip()
query = f"SELECT * FROM users WHERE id = {cleaned}"
'''
    analyzer = SQLInjectionAnalyzer("/user", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.SQL_INJECTION


def test_sqli_int_cast_safe_not_flagged():
    """Ensure integer casting protects against SQL injection detection."""
    code = '''
user_id = int(request.args.get("id"))
query = f"SELECT * FROM users WHERE id = {user_id}"
'''
    analyzer = SQLInjectionAnalyzer("/user", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 0


def test_xss_subscript_detected():
    """Ensure XSS with request subscript in f-string is detected."""
    code = '''
return f"<div>{request.args['name']}</div>"
'''
    analyzer = XSSAnalyzer("/profile", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.XSS


def test_xss_concat_detected():
    """Ensure XSS via HTML string concatenation is detected."""
    code = '''
name = request.args.get("name")
return "<h1>" + name + "</h1>"
'''
    analyzer = XSSAnalyzer("/profile", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.XSS


def test_xss_direct_call_concat_detected():
    """Ensure XSS via string concatenation with direct input call is detected."""
    code = '''
return "<h1>" + request.args.get("name") + "</h1>"
'''
    analyzer = XSSAnalyzer("/profile", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.XSS


def test_ssti_subscript_detected():
    """Ensure render_template_string with subscript is detected as SSTI."""
    code = '''
return render_template_string(request.args["tmpl"])
'''
    analyzer = SSTIAnalyzer("/render", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.SSTI


def test_ssti_string_template_safe():
    """Ensure standard library string.Template is not flagged as SSTI."""
    code = '''
import string
tmpl = string.Template("$greeting $name")
'''
    analyzer = SSTIAnalyzer("/render", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 0


def test_deserialization_pickle_load_detected():
    """Ensure pickle.load(f) is detected as insecure deserialization."""
    code = '''
import pickle
obj = pickle.load(f)
'''
    analyzer = DeserializationAnalyzer("/upload", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.INSECURE_DESERIALIZATION


def test_deserialization_yaml_safeloader_not_flagged():
    """Ensure yaml.load with SafeLoader is not flagged."""
    code = '''
import yaml
data = yaml.load(user_data, Loader=yaml.SafeLoader)
'''
    analyzer = DeserializationAnalyzer("/upload", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 0


def test_cli_load_directory_flask():
    """CLI should discover and load Flask app from directory."""
    app = load_app_from_path("demos/vulnerable-flask")
    assert app is not None
    assert hasattr(app, "route")


def test_cli_load_directory_django():
    """CLI should discover and load Django WSGI app from directory."""
    app = load_app_from_path("demos/vulnerable-django")
    assert app is not None


def test_sqli_format_call_detected():
    """Ensure SQL injection via .format() is detected."""
    code = '''
user_id = request.args.get("id")
query = "SELECT * FROM users WHERE id = {}".format(user_id)
'''
    analyzer = SQLInjectionAnalyzer("/user", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.SQL_INJECTION


def test_sqli_mod_formatting_detected():
    """Ensure SQL injection via % formatting is detected."""
    code = '''
user_id = request.args.get("id")
query = "SELECT * FROM users WHERE id = '%s'" % user_id
'''
    analyzer = SQLInjectionAnalyzer("/user", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.SQL_INJECTION


def test_sqli_multi_step_internal_function_taint_preserved():
    """Ensure function calls containing 'int' (e.g. internal_lookup) do not lose taint."""
    code = '''
uid = request.args['user']
res = internal_lookup(uid)
query = f"SELECT * FROM users WHERE name = '{res}'"
'''
    analyzer = SQLInjectionAnalyzer("/user", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.SQL_INJECTION


def test_xss_format_call_detected():
    """Ensure XSS via .format() with HTML tags is detected."""
    code = '''
name = request.args.get("name")
return "<h1>{}</h1>".format(name)
'''
    analyzer = XSSAnalyzer("/profile", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.XSS


def test_xss_mod_formatting_detected():
    """Ensure XSS via % formatting with HTML tags is detected."""
    code = '''
name = request.args.get("name")
return "<h1>%s</h1>" % name
'''
    analyzer = XSSAnalyzer("/profile", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.XSS


def test_open_redirect_safe_request_path_not_flagged():
    """Ensure internal redirection to request.path or request.get_full_path() is not flagged."""
    code = '''
if request.method == "POST":
    return redirect(request.path)
return HttpResponseRedirect(request.get_full_path())
'''
    analyzer = OpenRedirectAnalyzer("/profile", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 0


def test_open_redirect_keyword_arg_detected():
    """Ensure redirect with keyword argument target is detected."""
    code = '''
target = request.args.get("next")
return redirect(to=target)
'''
    analyzer = OpenRedirectAnalyzer("/login", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.OPEN_REDIRECT


def test_ssrf_keyword_arg_detected():
    """Ensure requests.get with url= keyword argument is detected."""
    code = '''
webhook_url = request.args.get("url")
requests.get(url=webhook_url)
'''
    analyzer = SSRFAnalyzer("/webhook", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.SSRF


def test_path_traversal_keyword_arg_detected():
    """Ensure open with file= keyword argument is detected."""
    code = '''
file_name = request.args.get("file")
with open(file=f"uploads/{file_name}", mode="r") as f:
    data = f.read()
'''
    analyzer = PathTraversalAnalyzer("/download", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.PATH_TRAVERSAL


def test_command_injection_safe_list_with_user_arg_not_flagged():
    """Ensure subprocess.run with argument list and shell=False is not flagged as command injection."""
    code = '''
user_file = request.args.get("file")
subprocess.run(["cat", user_file], shell=False, check=True)
'''
    analyzer = CommandInjectionAnalyzer("/view", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 0


def test_command_injection_list_with_shell_true_detected():
    """Ensure subprocess.run with argument list AND shell=True IS detected as command injection."""
    code = '''
ip = request.args.get("ip")
subprocess.run(["ping", ip], shell=True)
'''
    analyzer = CommandInjectionAnalyzer("/ping", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.COMMAND_INJECTION


def test_command_injection_keyword_arg_detected():
    """Ensure subprocess.run with args= keyword argument is detected."""
    code = '''
ip = request.args.get("ip")
subprocess.run(args=f"ping {ip}")
'''
    analyzer = CommandInjectionAnalyzer("/ping", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.COMMAND_INJECTION


def test_deserialization_from_pickle_import_loads():
    """Ensure from pickle import loads is detected."""
    code = '''
from pickle import loads
data = loads(request.args.get("data"))
'''
    analyzer = DeserializationAnalyzer("/upload", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.INSECURE_DESERIALIZATION


def test_deserialization_from_pickle_import_load():
    """Ensure from pickle import load is detected."""
    code = '''
from pickle import load
data = load(file_obj)
'''
    analyzer = DeserializationAnalyzer("/upload", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.INSECURE_DESERIALIZATION


def test_weak_crypto_hmac_md5_detected():
    """Ensure hmac.new with MD5 is detected as weak crypto."""
    code = '''
import hmac, hashlib
sig = hmac.new(b"secret", data, "md5").hexdigest()
'''
    analyzer = WeakCryptoAnalyzer("/auth", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.WEAK_CRYPTO


def test_ssti_from_string_import_template_safe():
    """Ensure from string import Template is not flagged as SSTI."""
    code = '''
from string import Template
tmpl = Template(f"Hello $name {user}")
'''
    analyzer = SSTIAnalyzer("/greet", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 0


def test_ssti_keyword_arg_detected():
    """Ensure render_template_string with keyword argument is detected."""
    code = '''
tmpl = request.args.get("tmpl")
return render_template_string(source=tmpl)
'''
    analyzer = SSTIAnalyzer("/render", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.SSTI


def test_command_injection_eval_detected():
    """Ensure eval() with user input is detected as command/code injection."""
    code = '''
expr = request.args.get("expr")
result = eval(expr)
'''
    analyzer = CommandInjectionAnalyzer("/calc", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.COMMAND_INJECTION


def test_command_injection_eval_safe_constant():
    """Ensure eval() with static constant expression is not flagged."""
    code = '''
result = eval("2 + 2")
'''
    analyzer = CommandInjectionAnalyzer("/calc", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 0


def test_command_injection_exec_detected():
    """Ensure exec() with user input is detected as command/code injection."""
    code = '''
user_script = request.form.get("code")
exec(user_script)
'''
    analyzer = CommandInjectionAnalyzer("/run", "test.py", code)
    findings = analyzer.analyze()
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.COMMAND_INJECTION


def test_taint_annassign_augassign_and_boolop_detected():
    """Annotated assignments, += concatenation, and `or` fallbacks retain taint."""
    sqli_ann = '''
def view():
    uid: str = request.args.get("id")
    return f"SELECT * FROM users WHERE id = {uid}"
'''
    assert len(SQLInjectionAnalyzer("/u", "app.py", sqli_ann).analyze()) == 1

    sqli_aug = '''
def view():
    q = "SELECT * FROM users WHERE id = "
    q += request.args.get("id")
    return q
'''
    assert len(SQLInjectionAnalyzer("/u", "app.py", sqli_aug).analyze()) == 1

    xss_aug = '''
def view():
    html = "<div>"
    html += request.args.get("q")
    return html
'''
    assert len(XSSAnalyzer("/s", "app.py", xss_aug).analyze()) == 1

    redir_boolop = '''
def view():
    return redirect(request.args.get("next") or "/")
'''
    assert len(OpenRedirectAnalyzer("/r", "app.py", redir_boolop).analyze()) == 1


def test_sanitization_reassignment_clears_taint_while_conditional_keeps_taint():
    """Unconditional sanitization clears taint, while if/else branches stay tainted."""
    safe_reassigned_int = '''
def view():
    uid = request.args.get("id")
    uid = int(uid)
    return f"SELECT * FROM users WHERE id = {uid}"
'''
    assert len(SQLInjectionAnalyzer("/u", "app.py", safe_reassigned_int).analyze()) == 0

    safe_html_escape = '''
def view():
    q = html.escape(request.args.get("q", ""))
    return f"<h1>{q}</h1>"
'''
    assert len(XSSAnalyzer("/s", "app.py", safe_html_escape).analyze()) == 0

    safe_secure_filename_reassign = '''
def view():
    fn = request.args.get("file")
    fn = secure_filename(fn)
    return open(f"uploads/{fn}")
'''
    assert len(PathTraversalAnalyzer("/d", "app.py", safe_secure_filename_reassign).analyze()) == 0

    cond_branch_vuln = '''
def view(flag):
    if flag:
        uid = request.args.get("id")
    else:
        uid = "1"
    return f"SELECT * FROM users WHERE id = {uid}"
'''
    assert len(SQLInjectionAnalyzer("/u", "app.py", cond_branch_vuln).analyze()) == 1


def test_class_based_view_scope_isolation_and_method_params():
    """Sibling CBV methods stay isolated while method parameters are tracked."""
    cbv_safe_sibling = '''
class MyView:
    def post(self, request):
        name = request.POST.get("name")
    def get(self, request):
        name = "Guest"
        return f"<h1>{name}</h1>"
'''
    assert len(XSSAnalyzer("/v", "views.py", cbv_safe_sibling).analyze()) == 0

    cbv_vuln_param = '''
class MyView:
    def get(self, request, user_id):
        return f"SELECT * FROM users WHERE id = {user_id}"
'''
    assert len(SQLInjectionAnalyzer("/v", "views.py", cbv_vuln_param).analyze()) == 1


def test_ssrf_requests_request_and_non_url_kwarg_guard():
    """requests.request('GET', user_url) is detected and client.get(user_id=...) is not."""
    vuln = '''
url = request.args.get("url")
requests.request("GET", url)
'''
    assert len(SSRFAnalyzer("/p", "app.py", vuln).analyze()) == 1

    safe = '''
uid = request.args.get("id")
client.get(user_id=uid)
'''
    assert len(SSRFAnalyzer("/p", "app.py", safe).analyze()) == 0


def test_yaml_positional_safeloader_and_unsafe_load():
    """Positional yaml.SafeLoader is safe while yaml.unsafe_load is always flagged."""
    safe = '''
import yaml
data = yaml.load(request.data, yaml.SafeLoader)
'''
    assert len(DeserializationAnalyzer("/y", "app.py", safe).analyze()) == 0

    unsafe = '''
import yaml
data = yaml.unsafe_load(request.data, Loader=yaml.SafeLoader)
'''
    assert len(DeserializationAnalyzer("/y", "app.py", unsafe).analyze()) == 1

    from_yaml = '''
from yaml import load
data = load(request.data)
'''
    assert len(DeserializationAnalyzer("/y", "app.py", from_yaml).analyze()) == 1


def test_command_injection_import_aliases_and_crypto_edges():
    """Subprocess import aliases and Crypto.Hash/usedforsecurity=False are handled accurately."""
    subproc = '''
from subprocess import run
cmd = request.args.get("cmd")
run(cmd, shell=True)
'''
    assert len(CommandInjectionAnalyzer("/c", "app.py", subproc).analyze()) == 1

    crypto_vuln = '''
import Crypto.Hash.MD5
h = Crypto.Hash.MD5.new(b"data")
'''
    assert len(WeakCryptoAnalyzer("/h", "app.py", crypto_vuln).analyze()) == 1

    crypto_safe = '''
import hashlib
h = hashlib.md5(b"data", usedforsecurity=False)
'''
    assert len(WeakCryptoAnalyzer("/h", "app.py", crypto_safe).analyze()) == 0


def test_jwt_reports_both_verify_false_and_hardcoded_secret_and_ignores_codecs():
    """jwt.decode with verify=False also reports hardcoded keys; codecs.decode is ignored."""
    from security_scanner.analyzers.a07_broken_authentication import JWTAnalyzer

    vuln = '''
import jwt
payload = jwt.decode(token, "hardcoded-jwt-secret", verify=False)
'''
    findings = JWTAnalyzer("/auth", "app.py", vuln).analyze()
    vtypes = {f.vuln_type for f in findings}
    assert VulnerabilityType.JWT_VULNERABILITY in vtypes
    assert VulnerabilityType.HARDCODED_SECRET in vtypes

    kw_key_vuln = '''
import jwt
payload = jwt.decode(token, key="hardcoded-jwt-secret", algorithms=["HS256"])
'''
    kw_findings = JWTAnalyzer("/auth", "app.py", kw_key_vuln).analyze()
    assert any(f.vuln_type == VulnerabilityType.HARDCODED_SECRET for f in kw_findings)

    safe_codecs = '''
from codecs import decode
text = decode(b"abc", "utf-8")
'''
    assert len(JWTAnalyzer("/auth", "app.py", safe_codecs).analyze()) == 0
