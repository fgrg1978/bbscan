"""Multi-LLM provider abstraction. Supports Anthropic, OpenAI, Ollama, and OpenAI-compatible APIs."""

import json
from dataclasses import dataclass


@dataclass
class LLMResponse:
    text_blocks: list[str]
    tool_calls: list[dict]  # [{"id": str, "name": str, "input": dict}]
    stop_reason: str  # "end_turn" or "tool_use"
    raw: object  # original response for debugging


class LLMProvider:
    def chat(self, system: str, messages: list, tools: list) -> LLMResponse:
        raise NotImplementedError


class AnthropicProvider(LLMProvider):
    def __init__(self, api_key: str, model: str = "claude-sonnet-4-20250514"):
        from anthropic import Anthropic
        self.client = Anthropic(api_key=api_key)
        self.model = model

    def chat(self, system: str, messages: list, tools: list) -> LLMResponse:
        tools_for_api = [{"name": t["name"], "description": t["description"], "input_schema": t["input_schema"]} for t in tools]

        response = self.client.messages.create(
            model=self.model,
            max_tokens=8096,
            system=system,
            tools=tools_for_api,
            messages=messages,
        )

        text_blocks = [b.text for b in response.content if b.type == "text" and b.text.strip()]
        tool_calls = [{"id": b.id, "name": b.name, "input": b.input} for b in response.content if b.type == "tool_use"]
        stop = "tool_use" if tool_calls else "end_turn"

        return LLMResponse(
            text_blocks=text_blocks,
            tool_calls=tool_calls,
            stop_reason=stop,
            raw=response,
        )

    def format_tool_results(self, results: list[dict]) -> dict:
        return {"role": "user", "content": [{"type": "tool_result", "tool_use_id": r["id"], "content": r["content"]} for r in results]}

    def format_assistant_message(self, response: LLMResponse) -> dict:
        return {"role": "assistant", "content": response.raw.content}


class OpenAIProvider(LLMProvider):
    def __init__(self, api_key: str, model: str = "gpt-4o", base_url: str | None = None):
        from openai import OpenAI
        kwargs = {"api_key": api_key}
        if base_url:
            kwargs["base_url"] = base_url
        self.client = OpenAI(**kwargs)
        self.model = model

    def _convert_tools(self, tools: list) -> list:
        return [{
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["input_schema"],
            }
        } for t in tools]

    def _convert_messages(self, system: str, messages: list) -> list:
        converted = [{"role": "system", "content": system}]
        for msg in messages:
            if msg["role"] == "assistant":
                content = msg.get("content", [])
                if isinstance(content, list) and any(isinstance(c, dict) and c.get("type") == "tool_result" for c in content):
                    # Tool results — already handled
                    continue
                # Check if it has our raw format
                if hasattr(content, '__iter__') and not isinstance(content, str):
                    # Anthropic format content blocks — convert
                    text_parts = []
                    tool_calls_oai = []
                    for block in content:
                        if hasattr(block, "type"):
                            if block.type == "text":
                                text_parts.append(block.text)
                            elif block.type == "tool_use":
                                tool_calls_oai.append({
                                    "id": block.id,
                                    "type": "function",
                                    "function": {"name": block.name, "arguments": json.dumps(block.input)},
                                })
                        elif isinstance(block, dict):
                            if block.get("type") == "text":
                                text_parts.append(block["text"])
                    oai_msg = {"role": "assistant", "content": "\n".join(text_parts) if text_parts else None}
                    if tool_calls_oai:
                        oai_msg["tool_calls"] = tool_calls_oai
                    converted.append(oai_msg)
                else:
                    converted.append(msg)
            elif msg["role"] == "user":
                content = msg.get("content", [])
                if isinstance(content, list) and content and isinstance(content[0], dict) and content[0].get("type") == "tool_result":
                    for tr in content:
                        converted.append({
                            "role": "tool",
                            "tool_call_id": tr["tool_use_id"],
                            "content": tr["content"],
                        })
                else:
                    converted.append(msg)
            else:
                converted.append(msg)
        return converted

    def chat(self, system: str, messages: list, tools: list) -> LLMResponse:
        oai_tools = self._convert_tools(tools)
        oai_messages = self._convert_messages(system, messages)

        response = self.client.chat.completions.create(
            model=self.model,
            messages=oai_messages,
            tools=oai_tools,
            tool_choice="auto",
        )

        choice = response.choices[0]
        message = choice.message

        text_blocks = [message.content] if message.content else []
        tool_calls = []
        if message.tool_calls:
            for tc in message.tool_calls:
                tool_calls.append({
                    "id": tc.id,
                    "name": tc.function.name,
                    "input": json.loads(tc.function.arguments),
                })

        stop = "tool_use" if tool_calls else "end_turn"
        return LLMResponse(text_blocks=text_blocks, tool_calls=tool_calls, stop_reason=stop, raw=response)

    def format_tool_results(self, results: list[dict]) -> list[dict]:
        return [{"role": "tool", "tool_call_id": r["id"], "content": r["content"]} for r in results]

    def format_assistant_message(self, response: LLMResponse) -> dict:
        msg = {"role": "assistant", "content": response.text_blocks[0] if response.text_blocks else None}
        if response.tool_calls:
            msg["tool_calls"] = [{
                "id": tc["id"],
                "type": "function",
                "function": {"name": tc["name"], "arguments": json.dumps(tc["input"])},
            } for tc in response.tool_calls]
        return msg


class OllamaProvider(OpenAIProvider):
    """Ollama uses OpenAI-compatible API."""
    def __init__(self, model: str = "llama3.1:70b", base_url: str = "http://localhost:11434/v1"):
        from openai import OpenAI
        self.client = OpenAI(api_key="ollama", base_url=base_url)
        self.model = model


def get_provider(provider_name: str, api_key: str = "", model: str = "", base_url: str = "") -> LLMProvider:
    providers = {
        "anthropic": lambda: AnthropicProvider(
            api_key=api_key,
            model=model or "claude-sonnet-4-20250514",
        ),
        "openai": lambda: OpenAIProvider(
            api_key=api_key,
            model=model or "gpt-4o",
        ),
        "ollama": lambda: OllamaProvider(
            model=model or "llama3.1:70b",
            base_url=base_url or "http://localhost:11434/v1",
        ),
        "openai-compatible": lambda: OpenAIProvider(
            api_key=api_key,
            model=model,
            base_url=base_url,
        ),
    }

    factory = providers.get(provider_name)
    if not factory:
        raise ValueError(f"Unknown provider: {provider_name}. Available: {list(providers.keys())}")
    return factory()
