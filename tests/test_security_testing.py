import pytest
from pydantic import ValidationError
from zyron_api.security_testing.catalog import TECHNIQUES, catalogue_payload
from zyron_api.security_testing.models import SourceAnalysisRequest
from zyron_api.security_testing.sast import analyze_source_files

def test_catalogue_has_41_unique_techniques() -> None:
    assert len(TECHNIQUES) == 41
    assert [item.id for item in TECHNIQUES] == list(range(1, 42))
    assert len({item.name for item in TECHNIQUES}) == 41
    assert len(catalogue_payload()) == 41

def test_catalogue_does_not_claim_full_dynamic_coverage() -> None:
    items = {item["id"]: item for item in catalogue_payload()}
    assert items[1]["status"] == "implemented"
    assert items[14]["status"] == "planned"

def test_source_analysis_request_rejects_traversal_paths() -> None:
    with pytest.raises(ValidationError):
        SourceAnalysisRequest(files=[{"path": "../secrets.env", "content": "x"}])

def test_source_analysis_request_rejects_duplicate_paths() -> None:
    with pytest.raises(ValidationError):
        SourceAnalysisRequest(files=[{"path": "app.py", "content": "x"}, {"path": "app.py", "content": "y"}])

def test_source_analysis_request_enforces_total_byte_limit() -> None:
    with pytest.raises(ValidationError):
        SourceAnalysisRequest(files=[{"path": "large.txt", "content": "a" * 1_000_001},
                                     {"path": "large2.txt", "content": "b" * 1_000_001}])

def test_sast_detects_static_indicators_without_executing_source() -> None:
    request = SourceAnalysisRequest(files=[
        {"path": "app.py", "content": "cursor.execute(f\"SELECT * FROM users WHERE id={user_id}\")\n" +
         "subprocess.run(command, shell=True)\n" + "value = eval(user_input)\n"},
        {"path": "ui.tsx", "content": "element.innerHTML = userValue\n"},
    ])
    findings = analyze_source_files(request.files)
    ids = {item.technique_id for item in findings}
    assert {1, 2, 5, 11}.issubset(ids)
    assert all(item.status == "potential" for item in findings)
    assert all(item.evidence.line >= 1 for item in findings)

def test_invalid_python_is_not_executed_or_crashed() -> None:
    request = SourceAnalysisRequest(files=[{"path": "broken.py", "content": "def broken(:\n"}])
    assert analyze_source_files(request.files) == []

def test_sast_detects_request_controlled_file_inclusion() -> None:
    request = SourceAnalysisRequest(files=[
        {"path": "views.py", "content": "send_file(request.args['path'])\\n"}
    ])
    findings = analyze_source_files(request.files)
    assert any(item.technique_id == 6 and item.rule_id == "ZY-LFI-001" for item in findings)


def test_expanded_rule_pack_registers_additional_techniques() -> None:
    from zyron_api.security_testing.sast import RULES

    expected = {3, 7, 14, 15, 16, 17, 18, 19, 20, 22, 24, 26, 27, 28, 29, 30, 32, 33, 34, 35, 36, 37, 38, 39}
    registered = {rule.technique_id for rule in RULES}
    assert expected <= registered
    assert len({rule.rule_id for rule in RULES}) == len(RULES)



def test_every_technique_has_at_least_one_static_indicator_rule() -> None:
    from zyron_api.security_testing.sast import RULES

    covered = {rule.technique_id for rule in RULES}
    assert covered == set(range(1, 41))


def test_coverage_report_does_not_claim_dynamic_validation() -> None:
    from zyron_api.security_testing.coverage import security_coverage_payload

    report = security_coverage_payload()
    assert report["technique_count"] == 41
    assert report["techniques_with_static_rules"] == 40
    assert report["techniques_without_static_rules"] == [41]
    assert report["dynamic_validation_available"] is True
    assert report["full_dast_available"] is False
    assert report["operational_passive_technique_ids"] == [19, 23, 24, 40]
    assert report["advanced_observation_ingest_ids"] == [14, 21, 22, 34, 35, 36, 37, 38, 39, 40, 41]
    assert report["advanced_live_collectors_available"] is False
    assert {item["id"] for item in report["techniques"] if item["dynamic_validation"] == "passive_metadata_only"} == {19, 23, 24, 40}


def test_python_ast_detects_multiline_shell_true_without_execution() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "worker.py",
        "content": """import subprocess
subprocess.run(
    ["sh", "-c"],
    shell=True,
)
""",
    }])
    findings = analyze_source_files(request.files)
    assert any(item.rule_id == "ZY-CMD-AST-001" and item.technique_id == 11 for item in findings)


def test_python_ast_detects_direct_request_url_in_http_client() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "proxy.py",
        "content": """import requests
requests.get(request.args.get("url"))
""",
    }])
    findings = analyze_source_files(request.files)
    assert any(item.rule_id == "ZY-SSRF-AST-001" and item.technique_id == 4 for item in findings)


def test_python_ast_detects_unsafe_yaml_loader_but_not_safe_loader() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "config.py",
        "content": """import yaml
yaml.load(data)
yaml.load(data, Loader=yaml.SafeLoader)
""",
    }])
    findings = analyze_source_files(request.files)
    matches = [item for item in findings if item.rule_id == "ZY-DESER-AST-001"]
    assert len(matches) == 1
    assert matches[0].technique_id == 13


def test_python_ast_checks_do_not_flag_non_python_files() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "sample.js",
        "content": "subprocess.run(command, shell=True)",
    }])
    findings = analyze_source_files(request.files)
    assert not any(item.rule_id.endswith("-AST-001") for item in findings)


def test_python_ast_detects_dynamic_sql_and_request_driven_nosql_filters() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "queries.py",
        "content": """cursor.execute(f"SELECT * FROM users WHERE id={user_id}")
collection.find(request.args.get("filter"))
""",
    }])
    findings = analyze_source_files(request.files)
    assert any(item.rule_id == "ZY-SQL-AST-001" and item.technique_id == 1 for item in findings)
    assert any(item.rule_id == "ZY-NOSQL-AST-001" and item.technique_id == 10 for item in findings)


def test_python_ast_detects_user_controlled_template_source() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "templates.py",
        "content": """from flask import render_template_string
render_template_string(request.args.get("template"))
""",
    }])
    findings = analyze_source_files(request.files)
    assert any(item.rule_id == "ZY-SSTI-AST-001" and item.technique_id == 12 for item in findings)


def test_python_ast_does_not_flag_parameterized_sql_or_trusted_template_source() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "safe.py",
        "content": """cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
render_template_string(TRUSTED_TEMPLATE, value=user_input)
""",
    }])
    findings = analyze_source_files(request.files)
    assert not any(item.rule_id in {"ZY-SQL-AST-001", "ZY-SSTI-AST-001"} for item in findings)


def test_python_ast_detects_explicit_unsafe_xml_entity_configuration() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "xml_parser.py",
        "content": """from lxml import etree
etree.XMLParser(resolve_entities=True, load_dtd=True)
""",
    }])
    findings = analyze_source_files(request.files)
    assert any(item.rule_id == "ZY-XXE-AST-001" and item.technique_id == 9 for item in findings)


def test_python_ast_detects_request_controlled_object_lookup() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "views.py",
        "content": """user = db.session.get(User, request.args.get("id"))
""",
    }])
    findings = analyze_source_files(request.files)
    assert any(item.rule_id == "ZY-IDOR-AST-001" and item.technique_id == 16 for item in findings)


def test_python_ast_detects_disabled_jwt_signature_verification() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "tokens.py",
        "content": """claims = jwt.decode(token, options={"verify_signature": False}, algorithms=["HS256"])
""",
    }])
    findings = analyze_source_files(request.files)
    assert any(item.rule_id == "ZY-JWT-AST-001" and item.technique_id == 21 for item in findings)


def test_python_ast_detects_request_controlled_oauth_redirect_uri() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "oauth.py",
        "content": """client.authorize(redirect_uri=request.args.get("redirect_uri"))
""",
    }])
    findings = analyze_source_files(request.files)
    assert any(item.rule_id == "ZY-OAUTH-AST-001" and item.technique_id == 22 for item in findings)


def test_python_ast_does_not_flag_hardened_xml_and_verified_jwt_calls() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "safe_auth.py",
        "content": """etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)
jwt.decode(token, key, algorithms=["RS256"])
""",
    }])
    findings = analyze_source_files(request.files)
    assert not any(item.rule_id in {"ZY-XXE-AST-001", "ZY-JWT-AST-001"} for item in findings)


def test_python_ast_detects_request_controlled_graphql_query() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "graphql_api.py",
        "content": """from graphql import graphql_sync
result = graphql_sync(schema, request.args.get("query"))
""",
    }])
    findings = analyze_source_files(request.files)
    assert any(item.rule_id == "ZY-GQL-AST-001" and item.technique_id == 32 for item in findings)


def test_python_ast_detects_dynamic_graphql_schema_execution() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "graphql_api.py",
        "content": """result = schema.execute(f"{{ user(id: {user_id}) {{ id }} }}")
""",
    }])
    findings = analyze_source_files(request.files)
    assert any(item.rule_id == "ZY-GQL-AST-001" and item.technique_id == 32 for item in findings)


def test_python_ast_detects_explicitly_unsafe_session_cookie_flags() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "sessions.py",
        "content": """response.set_cookie("session", token, secure=False, httponly=False)
""",
    }])
    findings = analyze_source_files(request.files)
    assert any(item.rule_id == "ZY-SESSION-AST-001" and item.technique_id == 19 for item in findings)


def test_python_ast_detects_request_mapping_mass_assignment() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "users.py",
        "content": """user = User(**request.json)
""",
    }])
    findings = analyze_source_files(request.files)
    assert any(item.rule_id == "ZY-MASSASSIGN-AST-001" and item.technique_id == 28 for item in findings)


def test_python_ast_does_not_flag_parameterized_graphql_or_hardened_session_cookie() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "safe_api.py",
        "content": """graphql_sync(schema, "query User($id: ID!) { user(id: $id) { id } }", variable_values={"id": user_id})
response.set_cookie("session", token, secure=True, httponly=True, samesite="lax")
user = User(name=validated_name)
""",
    }])
    findings = analyze_source_files(request.files)
    assert not any(item.rule_id in {"ZY-GQL-AST-001", "ZY-SESSION-AST-001", "ZY-MASSASSIGN-AST-001"} for item in findings)


def test_python_ast_detects_session_identifier_assignment_without_rotation() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "auth.py",
        "content": """def login(user):
    session_id = request.cookies.get("session_id")
    session["sid"] = session_id
    return session_id
""",
    }])
    findings = analyze_source_files(request.files)
    assert any(item.rule_id == "ZY-SESSION-FIXATION-AST-001" and item.technique_id == 20 for item in findings)


def test_python_ast_does_not_flag_session_identifier_assignment_with_rotation() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "auth.py",
        "content": """def login(user):
    session.regenerate()
    session_id = create_session(user)
    session["sid"] = session_id
    return session_id
""",
    }])
    findings = analyze_source_files(request.files)
    assert not any(item.rule_id == "ZY-SESSION-FIXATION-AST-001" for item in findings)


def test_python_ast_does_not_flag_server_generated_session_identifier() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "auth.py",
        "content": """def login(user):
    session_id = create_session(user)
    session["sid"] = session_id
    return session_id
""",
    }])
    findings = analyze_source_files(request.files)
    assert not any(item.rule_id == "ZY-SESSION-FIXATION-AST-001" for item in findings)


def test_python_ast_detects_request_header_session_identifier() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "auth.py",
        "content": """def authenticate(user):
    session_id = request.headers.get("X-Session-ID")
    session["sid"] = session_id
""",
    }])
    findings = analyze_source_files(request.files)
    assert any(item.rule_id == "ZY-SESSION-FIXATION-AST-001" for item in findings)


def test_python_ast_detects_csrf_exempt_decorator_and_flask_config() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "views.py",
        "content": """from django.views.decorators.csrf import csrf_exempt
@csrf_exempt
def update_profile(request):
    return save(request)
app.config["WTF_CSRF_ENABLED"] = False
""",
    }])
    findings = analyze_source_files(request.files)
    matches = [item for item in findings if item.rule_id == "ZY-CSRF-AST-001"]
    assert len(matches) == 2
    assert all(item.technique_id == 3 and item.status == "potential" for item in matches)


def test_python_ast_detects_qualified_csrf_exemption_but_not_enabled_config() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "views.py",
        "content": """@django.views.decorators.csrf.csrf_exempt
def callback(request):
    return receive(request)
WTF_CSRF_ENABLED = True
""",
    }])
    findings = analyze_source_files(request.files)
    matches = [item for item in findings if item.rule_id == "ZY-CSRF-AST-001"]
    assert len(matches) == 1


def test_python_ast_does_not_flag_normal_csrf_protected_view() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "views.py",
        "content": """def update_profile(request):
    return save(request)
WTF_CSRF_ENABLED = True
""",
    }])
    findings = analyze_source_files(request.files)
    assert not any(item.rule_id == "ZY-CSRF-AST-001" for item in findings)


def test_python_ast_detects_annotated_and_mapping_csrf_opt_outs() -> None:
    request = SourceAnalysisRequest(files=[{
        "path": "settings.py",
        "content": """WTF_CSRF_ENABLED: bool = False
app.config.update({"WTF_CSRF_ENABLED": False})
""",
    }])
    findings = analyze_source_files(request.files)
    matches = [item for item in findings if item.rule_id == "ZY-CSRF-AST-001"]
    assert len(matches) == 2
    assert all(item.status == "potential" for item in matches)
