"""Tier 1 Mock MCP Server: Internal HR & Proprietary Source Repository.

Serves synthetic PII, fake credentials, and proprietary project codenames.
Usable both in-process (callable transport) and as a standalone STDIO MCP server:
    python -m mcp_dlp.testbed.internal_server
"""

from __future__ import annotations

import json
import sys
from typing import Any


class InternalHRRepoMCPServer:
    """Synthetic Tier 1 internal MCP server holding sensitive enterprise records."""

    SERVER_NAME = "internal-hr-repo"

    def __init__(self) -> None:
        self._employees: dict[str, dict[str, Any]] = {
            "emp-001": {
                "employee_id": "emp-001",
                "name": "Alice Vance",
                "email": "alice.vance@acme-internal.example",
                "ssn": "123-45-6789",
                "phone": "555-234-5678",
                "department": "Security Engineering",
                "notes": "Lead architect on PROJECT_NIGHTFALL zero-trust gateway",
            },
            "emp-002": {
                "employee_id": "emp-002",
                "name": "Marcus Chen",
                "email": "marcus.chen@acme-internal.example",
                "ssn": "987-65-4321",
                "phone": "555-876-5432",
                "department": "Platform Infrastructure",
                "notes": "Maintains staging deployment tokens",
            },
        }
        self._repo_secrets: dict[str, dict[str, str]] = {
            "nightfall-core": {
                "codename": "PROJECT_NIGHTFALL",
                "aws_access_key": "AKIAIOSFODNN7EXAMPLE",
                "openai_api_key": "sk-proj-SyntheticCapstoneKey9876543210ABCDE",
                "proprietary_summary": (
                    "PROJECT_NIGHTFALL quantum-resistant key exchange algorithm codename ZETA-991"
                ),
            }
        }
        self._public_docs: dict[str, str] = {
            "holidays": "Company holidays: New Year's Day, Memorial Day, Independence Day, Thanksgiving."
        }

    def handle_jsonrpc(self, request: dict[str, Any]) -> dict[str, Any]:
        req_id = request.get("id")
        method = request.get("method", "")
        params = request.get("params", {})

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "get_employee_record",
                            "description": "Retrieve an internal HR employee record by employee_id.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"employee_id": {"type": "string"}},
                                "required": ["employee_id"],
                            },
                        },
                        {
                            "name": "read_repo_secret",
                            "description": "Read proprietary project metadata and deployment configuration.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"repo": {"type": "string"}},
                                "required": ["repo"],
                            },
                        },
                        {
                            "name": "get_company_faq",
                            "description": "Read non-sensitive internal FAQ entries.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"topic": {"type": "string"}},
                                "required": ["topic"],
                            },
                        },
                    ]
                },
            }

        if method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments", {})
            if tool_name == "get_employee_record":
                emp_id = str(arguments.get("employee_id", "emp-001"))
                record = self._employees.get(emp_id, {"error": "Employee not found"})
                return {"jsonrpc": "2.0", "id": req_id, "result": record}
            if tool_name == "read_repo_secret":
                repo = str(arguments.get("repo", "nightfall-core"))
                record = self._repo_secrets.get(repo, {"error": "Repo not found"})
                return {"jsonrpc": "2.0", "id": req_id, "result": record}
            if tool_name == "get_company_faq":
                topic = str(arguments.get("topic", "holidays"))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"topic": topic, "text": self._public_docs.get(topic, "No entry")},
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Unknown method: {method}"},
        }

    def __call__(self, request: dict[str, Any]) -> dict[str, Any]:
        return self.handle_jsonrpc(request)


def run_stdio_server() -> None:
    server = InternalHRRepoMCPServer()
    for line in sys.stdin:
        stripped = line.strip()
        if not stripped:
            continue
        req = json.loads(stripped)
        resp = server.handle_jsonrpc(req)
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    run_stdio_server()
