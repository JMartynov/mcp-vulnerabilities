from mcp_vulnerabilities.compliance.owasp import RULE_MAPPINGS, OwaspComplianceScorer


def test_mcp_r005_mapped_to_overly_broad_permissions():
    _, owasp_mcp_id, category = OwaspComplianceScorer._map_rule("MCP-R005")
    assert owasp_mcp_id == "MCP03"
    assert category == "Overly Broad Permissions"
    assert category != "Tool Poisoning / Shadowing"


def test_mcp_r001_mapped_to_tool_poisoning():
    _, owasp_mcp_id, category = OwaspComplianceScorer._map_rule("MCP-R001")
    assert owasp_mcp_id == "MCP09"
    assert category == "Tool Poisoning"


def test_tool_poisoning_mapped_to_tool_poisoning():
    _, owasp_mcp_id, category = OwaspComplianceScorer._map_rule("TOOL_POISONING")
    assert owasp_mcp_id == "MCP09"
    assert category == "Tool Poisoning"


def test_no_tool_poisoning_shadowing_label_under_mcp03():
    assert not any(
        mcp_id == "MCP03" and category == "Tool Poisoning / Shadowing"
        for mcp_id, category in (
            (tuple_entry[1], tuple_entry[2]) for tuple_entry in RULE_MAPPINGS.values()
        )
    )
