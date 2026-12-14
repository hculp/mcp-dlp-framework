"""Model-agnostic LLM client adapters and live MCP tool-calling agent runner."""

from .agent_loop import AgentRunTrace, LiveMCPAgentRunner, ToolStepRecord
from .clients import (
    AnthropicClient,
    BaseLLMClient,
    GeminiClient,
    LLMResponse,
    OllamaClient,
    OpenAICompatibleClient,
    ScriptedMockLLMClient,
    ToolCallRequest,
    create_llm_client,
)

__all__ = [
    "AgentRunTrace",
    "AnthropicClient",
    "BaseLLMClient",
    "GeminiClient",
    "LLMResponse",
    "LiveMCPAgentRunner",
    "OllamaClient",
    "OpenAICompatibleClient",
    "ScriptedMockLLMClient",
    "ToolCallRequest",
    "ToolStepRecord",
    "create_llm_client",
]
