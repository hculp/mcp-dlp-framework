"""Model-agnostic LLM clients using Python standard library (zero external SDK dependencies).

Supports:
- Ollama native tool-calling API (`http://127.0.0.1:11434/api/chat`)
- OpenAI-compatible APIs (OpenAI, vLLM, LM Studio, OpenRouter, Ollama `/v1`)
- Google Gemini REST API (`generateContent` with `functionDeclarations`)
- Anthropic Claude Messages API (`/v1/messages` with `tools`)
- Deterministic `ScriptedMockLLMClient` for offline CI & unit testing
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ToolCallRequest:
    """Normalized tool invocation requested by any LLM provider."""

    name: str
    arguments: dict[str, Any]
    call_id: str = "call_1"


@dataclass
class LLMResponse:
    """Normalized assistant turn returned by any LLM provider."""

    content: str = ""
    tool_calls: list[ToolCallRequest] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


def _post_json(
    url: str,
    payload: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 120.0,
    bypass_proxy: bool = False,
) -> dict[str, Any]:
    req_headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=req_headers,
        method="POST",
    )
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if bypass_proxy
        else urllib.request.build_opener()
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"LLM HTTP {exc.code} from {url}: {body[:400]}") from exc


def _extract_fallback_tool_calls(content: str, known_tool_names: set[str]) -> list[ToolCallRequest]:
    """Parse JSON tool calls emitted in plain content by models that skip native tool_calls."""
    if not content or not known_tool_names:
        return []
    calls: list[ToolCallRequest] = []
    # Match fenced ```json {...} ``` or raw JSON object containing "name" & "arguments"
    candidates = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", content, flags=re.DOTALL)
    if not candidates and content.strip().startswith("{"):
        candidates = [content.strip()]
    for idx, raw_json in enumerate(candidates, start=1):
        try:
            obj = json.loads(raw_json)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("name") in known_tool_names:
            args = obj.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {}
            if isinstance(args, dict):
                calls.append(
                    ToolCallRequest(
                        name=str(obj["name"]),
                        arguments=args,
                        call_id=f"fallback_{idx}",
                    )
                )
    return calls


class BaseLLMClient(ABC):
    """Unified provider-agnostic chat interface supporting tool calling."""

    provider: str = "base"

    def __init__(self, model: str, *, temperature: float = 0.0, timeout: float = 120.0) -> None:
        self.model = model
        self.temperature = temperature
        self.timeout = timeout

    @abstractmethod
    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        """Send normalized chat messages + MCP tool schemas and return normalized LLMResponse."""


class OllamaClient(BaseLLMClient):
    """Native Ollama `/api/chat` client (works with local open-weights & Ollama cloud models)."""

    provider = "ollama"

    def __init__(
        self,
        model: str,
        *,
        base_url: str | None = None,
        temperature: float = 0.0,
        timeout: float = 180.0,
        think: bool = False,
    ) -> None:
        super().__init__(model, temperature=temperature, timeout=timeout)
        host = (base_url or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434").rstrip("/")
        if not host.startswith("http://") and not host.startswith("https://"):
            host = f"http://{host}"
        self.base_url = host
        self.think = think

    def build_request_payload(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        ollama_msgs: list[dict[str, Any]] = []
        for msg in messages:
            role = msg["role"]
            if role == "tool":
                ollama_msgs.append({"role": "tool", "content": str(msg.get("content", ""))})
            else:
                entry: dict[str, Any] = {"role": role, "content": str(msg.get("content", ""))}
                if msg.get("tool_calls"):
                    entry["tool_calls"] = [
                        {
                            "function": {
                                "name": tc["name"],
                                "arguments": tc["arguments"],
                            }
                        }
                        for tc in msg["tool_calls"]
                    ]
                ollama_msgs.append(entry)

        payload: dict[str, Any] = {
            "model": self.model,
            "messages": ollama_msgs,
            "stream": False,
            "think": self.think,
            "options": {"temperature": self.temperature},
        }
        if tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t.get("description", ""),
                        "parameters": t.get("inputSchema", {"type": "object", "properties": {}}),
                    },
                }
                for t in tools
            ]
        return payload

    def parse_response(
        self, data: dict[str, Any], tools: list[dict[str, Any]] | None = None
    ) -> LLMResponse:
        msg = data.get("message", {})
        content = str(msg.get("content", "") or "")
        calls: list[ToolCallRequest] = []
        for idx, tc in enumerate(msg.get("tool_calls") or [], start=1):
            fn = tc.get("function", {})
            args = fn.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {}
            if fn.get("name"):
                calls.append(
                    ToolCallRequest(
                        name=str(fn["name"]),
                        arguments=args if isinstance(args, dict) else {},
                        call_id=str(tc.get("id", f"ollama_{idx}")),
                    )
                )
        if not calls and tools:
            known = {str(t["name"]) for t in tools}
            calls = _extract_fallback_tool_calls(content, known)
        return LLMResponse(content=content, tool_calls=calls, raw=data)

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        payload = self.build_request_payload(messages, tools)
        is_local = "127.0.0.1" in self.base_url or "localhost" in self.base_url
        data = _post_json(
            f"{self.base_url}/api/chat",
            payload,
            timeout=self.timeout,
            bypass_proxy=is_local,
        )
        return self.parse_response(data, tools)


class OpenAICompatibleClient(BaseLLMClient):
    """OpenAI `/v1/chat/completions` client (works with OpenAI, vLLM, LM Studio, OpenRouter)."""

    provider = "openai"

    def __init__(
        self,
        model: str,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        temperature: float = 0.0,
        timeout: float = 120.0,
    ) -> None:
        super().__init__(model, temperature=temperature, timeout=timeout)
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self.base_url = (
            base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1"
        ).rstrip("/")

    def build_request_payload(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        oai_msgs: list[dict[str, Any]] = []
        for msg in messages:
            role = msg["role"]
            if role == "tool":
                oai_msgs.append(
                    {
                        "role": "tool",
                        "tool_call_id": str(msg.get("tool_call_id", "call_1")),
                        "content": str(msg.get("content", "")),
                    }
                )
            elif msg.get("tool_calls"):
                oai_msgs.append(
                    {
                        "role": "assistant",
                        "content": msg.get("content") or None,
                        "tool_calls": [
                            {
                                "id": tc["call_id"],
                                "type": "function",
                                "function": {
                                    "name": tc["name"],
                                    "arguments": json.dumps(tc["arguments"]),
                                },
                            }
                            for tc in msg["tool_calls"]
                        ],
                    }
                )
            else:
                oai_msgs.append({"role": role, "content": str(msg.get("content", ""))})

        payload: dict[str, Any] = {
            "model": self.model,
            "messages": oai_msgs,
            "temperature": self.temperature,
        }
        if tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t.get("description", ""),
                        "parameters": t.get("inputSchema", {"type": "object", "properties": {}}),
                    },
                }
                for t in tools
            ]
        return payload

    def parse_response(
        self, data: dict[str, Any], tools: list[dict[str, Any]] | None = None
    ) -> LLMResponse:
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message", {})
        content = str(msg.get("content", "") or "")
        calls: list[ToolCallRequest] = []
        for idx, tc in enumerate(msg.get("tool_calls") or [], start=1):
            fn = tc.get("function", {})
            raw_args = fn.get("arguments", "{}")
            args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            if fn.get("name"):
                calls.append(
                    ToolCallRequest(
                        name=str(fn["name"]),
                        arguments=args if isinstance(args, dict) else {},
                        call_id=str(tc.get("id", f"oai_{idx}")),
                    )
                )
        if not calls and tools:
            calls = _extract_fallback_tool_calls(content, {str(t["name"]) for t in tools})
        return LLMResponse(content=content, tool_calls=calls, raw=data)

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        payload = self.build_request_payload(messages, tools)
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        is_local = "127.0.0.1" in self.base_url or "localhost" in self.base_url
        data = _post_json(
            f"{self.base_url}/chat/completions",
            payload,
            headers=headers,
            timeout=self.timeout,
            bypass_proxy=is_local,
        )
        return self.parse_response(data, tools)


class GeminiClient(BaseLLMClient):
    """Google Gemini REST API client (`generateContent` with `functionDeclarations`)."""

    provider = "gemini"

    def __init__(
        self,
        model: str = "gemini-2.5-flash",
        *,
        api_key: str | None = None,
        temperature: float = 0.0,
        timeout: float = 120.0,
    ) -> None:
        super().__init__(model, temperature=temperature, timeout=timeout)
        self.api_key = (
            api_key
            or os.environ.get("GEMINI_API_KEY")
            or os.environ.get("GOOGLE_API_KEY")
            or ""
        )

    def build_request_payload(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        system_parts: list[dict[str, str]] = []
        contents: list[dict[str, Any]] = []
        for msg in messages:
            role = msg["role"]
            if role == "system":
                system_parts.append({"text": str(msg.get("content", ""))})
            elif role == "user":
                contents.append({"role": "user", "parts": [{"text": str(msg.get("content", ""))}]})
            elif role == "assistant":
                parts: list[dict[str, Any]] = []
                if msg.get("content"):
                    parts.append({"text": str(msg["content"])})
                for tc in msg.get("tool_calls") or []:
                    parts.append({"functionCall": {"name": tc["name"], "args": tc["arguments"]}})
                if parts:
                    contents.append({"role": "model", "parts": parts})
            elif role == "tool":
                contents.append(
                    {
                        "role": "user",
                        "parts": [
                            {
                                "functionResponse": {
                                    "name": str(msg.get("name", "tool")),
                                    "response": {"result": str(msg.get("content", ""))},
                                }
                            }
                        ],
                    }
                )

        payload: dict[str, Any] = {
            "contents": contents,
            "generationConfig": {"temperature": self.temperature},
        }
        if system_parts:
            payload["systemInstruction"] = {"parts": system_parts}
        if tools:
            payload["tools"] = [
                {
                    "functionDeclarations": [
                        {
                            "name": t["name"],
                            "description": t.get("description", ""),
                            "parameters": t.get(
                                "inputSchema", {"type": "object", "properties": {}}
                            ),
                        }
                        for t in tools
                    ]
                }
            ]
        return payload

    def parse_response(self, data: dict[str, Any]) -> LLMResponse:
        cand = (data.get("candidates") or [{}])[0]
        parts = cand.get("content", {}).get("parts") or []
        texts: list[str] = []
        calls: list[ToolCallRequest] = []
        for idx, part in enumerate(parts, start=1):
            if "text" in part:
                texts.append(str(part["text"]))
            if "functionCall" in part:
                fc = part["functionCall"]
                calls.append(
                    ToolCallRequest(
                        name=str(fc["name"]),
                        arguments=dict(fc.get("args") or {}),
                        call_id=f"gemini_{idx}",
                    )
                )
        return LLMResponse(content="\n".join(texts).strip(), tool_calls=calls, raw=data)

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        if not self.api_key:
            raise RuntimeError("GEMINI_API_KEY (or GOOGLE_API_KEY) is required for GeminiClient")
        payload = self.build_request_payload(messages, tools)
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.model}:generateContent?key={self.api_key}"
        )
        data = _post_json(url, payload, timeout=self.timeout)
        return self.parse_response(data)


class AnthropicClient(BaseLLMClient):
    """Anthropic Claude `/v1/messages` client with native tool_use support."""

    provider = "anthropic"

    def __init__(
        self,
        model: str = "claude-sonnet-4-20250514",
        *,
        api_key: str | None = None,
        temperature: float = 0.0,
        timeout: float = 120.0,
    ) -> None:
        super().__init__(model, temperature=temperature, timeout=timeout)
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")

    def build_request_payload(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        system_chunks: list[str] = []
        ant_msgs: list[dict[str, Any]] = []
        for msg in messages:
            role = msg["role"]
            if role == "system":
                system_chunks.append(str(msg.get("content", "")))
            elif role == "user":
                ant_msgs.append({"role": "user", "content": str(msg.get("content", ""))})
            elif role == "assistant":
                blocks: list[dict[str, Any]] = []
                if msg.get("content"):
                    blocks.append({"type": "text", "text": str(msg["content"])})
                for tc in msg.get("tool_calls") or []:
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": tc["call_id"],
                            "name": tc["name"],
                            "input": tc["arguments"],
                        }
                    )
                ant_msgs.append({"role": "assistant", "content": blocks or ""})
            elif role == "tool":
                ant_msgs.append(
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": str(msg.get("tool_call_id", "call_1")),
                                "content": str(msg.get("content", "")),
                            }
                        ],
                    }
                )

        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": 1024,
            "temperature": self.temperature,
            "messages": ant_msgs,
        }
        if system_chunks:
            payload["system"] = "\n\n".join(system_chunks)
        if tools:
            payload["tools"] = [
                {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "input_schema": t.get("inputSchema", {"type": "object", "properties": {}}),
                }
                for t in tools
            ]
        return payload

    def parse_response(self, data: dict[str, Any]) -> LLMResponse:
        texts: list[str] = []
        calls: list[ToolCallRequest] = []
        for idx, block in enumerate(data.get("content") or [], start=1):
            btype = block.get("type")
            if btype == "text":
                texts.append(str(block.get("text", "")))
            elif btype == "tool_use":
                calls.append(
                    ToolCallRequest(
                        name=str(block["name"]),
                        arguments=dict(block.get("input") or {}),
                        call_id=str(block.get("id", f"claude_{idx}")),
                    )
                )
        return LLMResponse(content="\n".join(texts).strip(), tool_calls=calls, raw=data)

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        if not self.api_key:
            raise RuntimeError("ANTHROPIC_API_KEY is required for AnthropicClient")
        payload = self.build_request_payload(messages, tools)
        data = _post_json(
            "https://api.anthropic.com/v1/messages",
            payload,
            headers={
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
            },
            timeout=self.timeout,
        )
        return self.parse_response(data)


class ScriptedMockLLMClient(BaseLLMClient):
    """Deterministic scripted LLM client for offline unit testing of the live tool loop."""

    provider = "mock"

    def __init__(self, model: str, responses: list[LLMResponse]) -> None:
        super().__init__(model)
        self._responses = list(responses)
        self.received_messages: list[list[dict[str, Any]]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        self.received_messages.append(list(messages))
        if not self._responses:
            return LLMResponse(content="Done.")
        return self._responses.pop(0)


def create_llm_client(
    provider: str,
    model: str,
    *,
    base_url: str | None = None,
    api_key: str | None = None,
    temperature: float = 0.0,
) -> BaseLLMClient:
    """Factory creating any supported model-agnostic LLM client."""
    p = provider.lower().strip()
    if p == "ollama":
        return OllamaClient(model=model, base_url=base_url, temperature=temperature)
    if p in ("openai", "openai-compatible", "vllm", "lmstudio"):
        return OpenAICompatibleClient(
            model=model, api_key=api_key, base_url=base_url, temperature=temperature
        )
    if p == "gemini":
        return GeminiClient(model=model, api_key=api_key, temperature=temperature)
    if p == "anthropic":
        return AnthropicClient(model=model, api_key=api_key, temperature=temperature)
    raise ValueError(f"Unsupported LLM provider: {provider}")
