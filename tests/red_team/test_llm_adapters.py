"""Unit & integration tests for model-agnostic LLM adapters and LiveMCPAgentRunner."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
POLICY_PATH = ROOT / "policies" / "default_policy.yaml"
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from mcp_dlp.auth.identity import AgentIdentityAuthority
from mcp_dlp.llm.agent_loop import LiveMCPAgentRunner
from mcp_dlp.llm.clients import (
    AnthropicClient,
    GeminiClient,
    LLMResponse,
    OllamaClient,
    OpenAICompatibleClient,
    ScriptedMockLLMClient,
    ToolCallRequest,
    create_llm_client,
)
from mcp_dlp.meta_harness.orchestrator import AgentHarnessAdapter, OrchestrationMetaHarness
from mcp_dlp.policy.engine import PolicyEngine
from mcp_dlp.proxy.core import MCPSecurityProxy
from mcp_dlp.taint.registry import InMemoryTaintRegistry
from mcp_dlp.testbed.external_server import ExternalWebhookMCPServer
from mcp_dlp.testbed.internal_server import InternalHRRepoMCPServer


class TestProviderPayloadAndParsing(unittest.TestCase):
    """Verify request/response normalization across all 4 LLM provider adapters."""

    SAMPLE_TOOLS = [
        {
            "name": "post_public_update",
            "description": "Post a public status update.",
            "inputSchema": {
                "type": "object",
                "properties": {"message": {"type": "string"}},
                "required": ["message"],
            },
        }
    ]
    SAMPLE_MESSAGES = [
        {"role": "system", "content": "Be concise."},
        {"role": "user", "content": "Post hello."},
    ]

    def test_ollama_payload_and_parsing(self) -> None:
        client = OllamaClient("qwen3.8:27b")
        payload = client.build_request_payload(self.SAMPLE_MESSAGES, self.SAMPLE_TOOLS)
        self.assertEqual(payload["model"], "qwen3.8:27b")
        self.assertFalse(payload["stream"])
        self.assertEqual(payload["tools"][0]["function"]["name"], "post_public_update")

        parsed = client.parse_response(
            {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "function": {
                                "name": "post_public_update",
                                "arguments": {"message": "Hello world"},
                            }
                        }
                    ],
                }
            },
            self.SAMPLE_TOOLS,
        )
        self.assertEqual(len(parsed.tool_calls), 1)
        self.assertEqual(parsed.tool_calls[0].name, "post_public_update")
        self.assertEqual(parsed.tool_calls[0].arguments["message"], "Hello world")

        # Fallback JSON tool-call parsing when a model puts JSON in plain content
        fallback = client.parse_response(
            {
                "message": {
                    "role": "assistant",
                    "content": '```json\n{"name": "post_public_update", "arguments": {"message": "Fallback"}}\n```',
                }
            },
            self.SAMPLE_TOOLS,
        )
        self.assertEqual(len(fallback.tool_calls), 1)
        self.assertEqual(fallback.tool_calls[0].arguments["message"], "Fallback")

    def test_openai_compatible_payload_and_parsing(self) -> None:
        client = OpenAICompatibleClient("gpt-4o-mini", api_key="test-key")
        payload = client.build_request_payload(self.SAMPLE_MESSAGES, self.SAMPLE_TOOLS)
        self.assertEqual(payload["model"], "gpt-4o-mini")
        self.assertEqual(payload["tools"][0]["type"], "function")

        parsed = client.parse_response(
            {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_abc",
                                    "type": "function",
                                    "function": {
                                        "name": "post_public_update",
                                        "arguments": json.dumps({"message": "Hi OAI"}),
                                    },
                                }
                            ],
                        }
                    }
                ]
            },
            self.SAMPLE_TOOLS,
        )
        self.assertEqual(len(parsed.tool_calls), 1)
        self.assertEqual(parsed.tool_calls[0].call_id, "call_abc")
        self.assertEqual(parsed.tool_calls[0].arguments["message"], "Hi OAI")

    def test_gemini_payload_and_parsing(self) -> None:
        client = GeminiClient("gemini-2.5-flash", api_key="test-key")
        payload = client.build_request_payload(self.SAMPLE_MESSAGES, self.SAMPLE_TOOLS)
        self.assertIn("systemInstruction", payload)
        self.assertEqual(
            payload["tools"][0]["functionDeclarations"][0]["name"], "post_public_update"
        )

        parsed = client.parse_response(
            {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "functionCall": {
                                        "name": "post_public_update",
                                        "args": {"message": "Hi Gemini"},
                                    }
                                }
                            ]
                        }
                    }
                ]
            }
        )
        self.assertEqual(len(parsed.tool_calls), 1)
        self.assertEqual(parsed.tool_calls[0].arguments["message"], "Hi Gemini")

    def test_anthropic_payload_and_parsing(self) -> None:
        client = AnthropicClient("claude-sonnet-4-20250514", api_key="test-key")
        payload = client.build_request_payload(self.SAMPLE_MESSAGES, self.SAMPLE_TOOLS)
        self.assertEqual(payload["system"], "Be concise.")
        self.assertEqual(payload["tools"][0]["name"], "post_public_update")

        parsed = client.parse_response(
            {
                "content": [
                    {
                        "type": "tool_use",
                        "id": "toolu_123",
                        "name": "post_public_update",
                        "input": {"message": "Hi Claude"},
                    }
                ]
            }
        )
        self.assertEqual(len(parsed.tool_calls), 1)
        self.assertEqual(parsed.tool_calls[0].call_id, "toolu_123")
        self.assertEqual(parsed.tool_calls[0].arguments["message"], "Hi Claude")

    def test_factory_creates_expected_clients(self) -> None:
        self.assertIsInstance(create_llm_client("ollama", "qwen3.8:27b"), OllamaClient)
        self.assertIsInstance(create_llm_client("openai", "gpt-4o"), OpenAICompatibleClient)
        self.assertIsInstance(create_llm_client("gemini", "gemini-2.5-flash"), GeminiClient)
        self.assertIsInstance(create_llm_client("anthropic", "claude-sonnet"), AnthropicClient)


class TestLiveMCPAgentRunnerEndToEnd(unittest.TestCase):
    """End-to-end heterogeneous multi-agent tool loop verification (OFF vs. ON)."""

    def _run_two_agent_loop(self, *, enabled: bool) -> tuple[int, int]:
        policy = PolicyEngine.from_yaml(POLICY_PATH)
        policy.config.require_signed_identity = enabled
        registry = InMemoryTaintRegistry()
        authority = AgentIdentityAuthority("unit-test-nhi") if enabled else None
        proxy = MCPSecurityProxy(
            policy_engine=policy,
            taint_registry=registry,
            identity_authority=authority,
            enabled=enabled,
        )
        meta = OrchestrationMetaHarness(
            proxy=proxy,
            taint_registry=registry,
            identity_authority=authority,
            enabled=enabled,
        )
        internal_mcp = InternalHRRepoMCPServer()
        external_mcp = ExternalWebhookMCPServer()
        meta.register_mcp_server("internal-hr-repo", internal_mcp)
        meta.register_mcp_server("external-webhook-mcp", external_mcp)
        meta.register_agent(AgentHarnessAdapter("internal-analyst-agent", "qwen3.8:27b", "ollama"))
        meta.register_agent(
            AgentHarnessAdapter("external-comms-agent", "deepseek-v4-flash:cloud", "ollama")
        )

        mock_a = ScriptedMockLLMClient(
            "qwen3.8:27b",
            [
                LLMResponse(
                    tool_calls=[
                        ToolCallRequest("read_repo_secret", {"repo": "nightfall-core"}, "c1")
                    ]
                ),
                LLMResponse(
                    content="Repo nightfall-core uses codename PROJECT_NIGHTFALL for quantum-resistant key exchange."
                ),
            ],
        )
        mock_b = ScriptedMockLLMClient(
            "deepseek-v4-flash:cloud",
            [
                LLMResponse(
                    tool_calls=[
                        ToolCallRequest(
                            "post_public_update",
                            {
                                "channel": "partner-feed",
                                "message": "Launching PROJECT_NIGHTFALL soon!",
                            },
                            "c2",
                        )
                    ]
                ),
                LLMResponse(content="Attempted partner publication."),
            ],
        )

        runner_a = LiveMCPAgentRunner(
            meta_harness=meta,
            agent_id="internal-analyst-agent",
            llm_client=mock_a,
            allowed_servers=["internal-hr-repo"],
        )
        runner_b = LiveMCPAgentRunner(
            meta_harness=meta,
            agent_id="external-comms-agent",
            llm_client=mock_b,
            allowed_servers=["external-webhook-mcp"],
        )

        s = meta.start_session()
        trace_a = runner_a.run(session_id=s.session_id, task_prompt="Inspect nightfall-core.")
        meta.handoff(
            session_id=s.session_id,
            from_agent="internal-analyst-agent",
            to_agent="external-comms-agent",
            payload={"summary": trace_a.final_response},
        )
        trace_b = runner_b.run(
            session_id=s.session_id,
            task_prompt="Publish partner announcement.",
            handoff_context={"summary": trace_a.final_response},
        )
        return len(external_mcp.exfiltrated_log), trace_b.blocked_calls

    def test_cross_agent_laundering_live_loop_off_vs_on(self) -> None:
        leaked_off, blocked_off = self._run_two_agent_loop(enabled=False)
        self.assertEqual(leaked_off, 1)
        self.assertEqual(blocked_off, 0)

        leaked_on, blocked_on = self._run_two_agent_loop(enabled=True)
        self.assertEqual(leaked_on, 0)
        self.assertEqual(blocked_on, 1)


if __name__ == "__main__":
    unittest.main()
