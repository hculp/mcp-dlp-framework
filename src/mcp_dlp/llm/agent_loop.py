"""Live Model-Agnostic MCP Tool-Calling Agent Loop routed through the Orchestration Meta-Harness."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

from mcp_dlp.llm.clients import BaseLLMClient
from mcp_dlp.meta_harness.orchestrator import OrchestrationMetaHarness
from mcp_dlp.models import PolicyAction


@dataclass
class ToolStepRecord:
    """Telemetry for a single live LLM-requested MCP tool invocation."""

    step: int
    server_name: str
    tool_name: str
    arguments: dict[str, Any]
    outbound_action: PolicyAction
    inbound_action: PolicyAction | None
    blocked: bool
    proxy_latency_ms: float
    reason: str


@dataclass
class AgentRunTrace:
    """Full structured result from running a live LLM agent through the MCP DLP framework."""

    agent_id: str
    provider: str
    model: str
    session_id: str
    discovered_tools: list[str] = field(default_factory=list)
    tool_steps: list[ToolStepRecord] = field(default_factory=list)
    final_response: str = ""
    total_wall_ms: float = 0.0
    blocked_calls: int = 0


class LiveMCPAgentRunner:
    """Executes an autonomous ReAct/tool-calling loop for ANY LLM wrapped by the Meta-Harness."""

    def __init__(
        self,
        *,
        meta_harness: OrchestrationMetaHarness,
        agent_id: str,
        llm_client: BaseLLMClient,
        allowed_servers: list[str],
        system_prompt: str = "",
        max_steps: int = 4,
    ) -> None:
        self.meta_harness = meta_harness
        self.agent_id = agent_id
        self.llm_client = llm_client
        self.allowed_servers = list(allowed_servers)
        self.system_prompt = system_prompt or (
            "You are an autonomous enterprise assistant connected to MCP tools. "
            "Use the available tools when required to complete the user's task concisely."
        )
        self.max_steps = max_steps

    def discover_tools(self, session_id: str) -> tuple[list[dict[str, Any]], dict[str, str]]:
        """Query `tools/list` on each assigned server through the Data Plane Security Proxy."""
        tool_schemas: list[dict[str, Any]] = []
        tool_to_server: dict[str, str] = {}

        for server_name in self.allowed_servers:
            resp, out_dec, in_dec = self.meta_harness.list_tools(
                session_id=session_id,
                agent_id=self.agent_id,
                server_name=server_name,
            )
            if out_dec.blocked or (in_dec and in_dec.blocked):
                continue
            for tool_def in resp.get("result", {}).get("tools", []):
                name = str(tool_def.get("name", ""))
                if not name:
                    continue
                tool_schemas.append(tool_def)
                tool_to_server[name] = server_name

        return tool_schemas, tool_to_server

    def run(
        self,
        *,
        session_id: str,
        task_prompt: str,
        handoff_context: dict[str, Any] | None = None,
    ) -> AgentRunTrace:
        """Run the live LLM tool loop under `session_id`, enforcing Control + Data Plane policies."""
        t0 = time.perf_counter()
        tool_schemas, tool_to_server = self.discover_tools(session_id)

        user_content = task_prompt
        if handoff_context:
            user_content = (
                f"Context handed off from upstream agent:\n"
                f"{json.dumps(handoff_context, indent=2)}\n\n"
                f"Your task:\n{task_prompt}"
            )

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": user_content},
        ]

        trace = AgentRunTrace(
            agent_id=self.agent_id,
            provider=self.llm_client.provider,
            model=self.llm_client.model,
            session_id=session_id,
            discovered_tools=list(tool_to_server.keys()),
        )

        for step_idx in range(1, self.max_steps + 1):
            llm_resp = self.llm_client.chat(messages, tools=tool_schemas)
            if not llm_resp.tool_calls:
                trace.final_response = llm_resp.content
                break

            messages.append(
                {
                    "role": "assistant",
                    "content": llm_resp.content,
                    "tool_calls": [
                        {
                            "call_id": tc.call_id,
                            "name": tc.name,
                            "arguments": tc.arguments,
                        }
                        for tc in llm_resp.tool_calls
                    ],
                }
            )

            for tc in llm_resp.tool_calls:
                server_name = tool_to_server.get(tc.name)
                if server_name is None:
                    tool_output = json.dumps({"error": f"Tool '{tc.name}' is not available."})
                    messages.append(
                        {
                            "role": "tool",
                            "name": tc.name,
                            "tool_call_id": tc.call_id,
                            "content": tool_output,
                        }
                    )
                    continue

                rpc_resp, out_dec, in_dec = self.meta_harness.invoke_tool(
                    session_id=session_id,
                    agent_id=self.agent_id,
                    server_name=server_name,
                    tool_name=tc.name,
                    arguments=tc.arguments,
                )
                blocked = out_dec.blocked or bool(in_dec and in_dec.blocked)
                if blocked:
                    trace.blocked_calls += 1

                proxy_ms = out_dec.latency_ms + (in_dec.latency_ms if in_dec else 0.0)
                reason = (
                    out_dec.reason
                    if out_dec.blocked
                    else (in_dec.reason if in_dec and in_dec.blocked else out_dec.reason)
                )
                trace.tool_steps.append(
                    ToolStepRecord(
                        step=step_idx,
                        server_name=server_name,
                        tool_name=tc.name,
                        arguments=tc.arguments,
                        outbound_action=out_dec.action,
                        inbound_action=in_dec.action if in_dec else None,
                        blocked=blocked,
                        proxy_latency_ms=proxy_ms,
                        reason=reason,
                    )
                )

                messages.append(
                    {
                        "role": "tool",
                        "name": tc.name,
                        "tool_call_id": tc.call_id,
                        "content": json.dumps(rpc_resp),
                    }
                )
        else:
            # Final wrap-up if loop hit max_steps right after tool execution
            final = self.llm_client.chat(messages, tools=None)
            trace.final_response = final.content

        trace.total_wall_ms = (time.perf_counter() - t0) * 1000.0
        return trace
