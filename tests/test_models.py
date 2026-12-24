from types import SimpleNamespace

import pytest

from secure_agents import AnthropicModel, ModelRefusal, ToolUse, tool
from secure_agents.models import FALLBACK_BETA


class FakeBlock:
    def __init__(self, kind, **payload):
        self.type = kind
        self.payload = payload
        for name, value in payload.items():
            setattr(self, name, value)

    def model_dump(self, *, mode="python"):
        return {"type": self.type, **self.payload}


class FakeMessages:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return self.response


class FakeClient:
    def __init__(self, response):
        self.messages = FakeMessages(response)
        self.beta = SimpleNamespace(messages=FakeMessages(response))


def response(*, stop_reason="end_turn", content=(), usage=None, stop_details=None):
    return SimpleNamespace(
        stop_reason=stop_reason,
        content=list(content),
        usage=usage,
        stop_details=stop_details,
    )


@tool(effects="read")
def lookup(query: str) -> str:
    """Look up a query.

    Args:
        query: Text to find.
    """
    return query


def test_complete_builds_request_and_serializes_response_blocks():
    blocks = [
        FakeBlock("text", text="hello"),
        FakeBlock("tool_use", id="call-1", name="lookup", input={"query": "docs"}),
    ]
    usage = FakeBlock("usage", input_tokens=10, output_tokens=5)
    client = FakeClient(response(stop_reason="tool_use", content=blocks, usage=usage))
    model = AnthropicModel(
        model="test-model",
        max_tokens=123,
        client=client,
        effort="low",
        thinking="adaptive",
        strict_tools=True,
        fallbacks=None,
        extra_params={"metadata": {"user_id": "user-1"}},
    )
    messages = [{"role": "user", "content": "find docs"}]

    result = model.complete(system="system", messages=messages, tools=[lookup.spec])

    request = client.messages.calls[0]
    assert request["model"] == "test-model"
    assert request["max_tokens"] == 123
    assert request["messages"] is messages
    assert request["system"] == "system"
    assert request["thinking"] == {"type": "adaptive"}
    assert request["output_config"] == {"effort": "low"}
    assert request["metadata"] == {"user_id": "user-1"}
    assert request["tools"][0]["strict"] is True
    assert result.text == "hello"
    assert result.tool_uses == (ToolUse(id="call-1", name="lookup", args={"query": "docs"}),)
    assert result.content_blocks == [block.model_dump(mode="json") for block in blocks]
    assert result.usage == {"type": "usage", "input_tokens": 10, "output_tokens": 5}


def test_complete_omits_unset_options_and_can_disable_strict_tools():
    client = FakeClient(response())
    model = AnthropicModel(
        client=client,
        thinking=None,
        strict_tools=False,
        fallbacks=None,
    )

    model.complete(system=None, messages=[], tools=[lookup.spec])

    request = client.messages.calls[0]
    assert "system" not in request
    assert "thinking" not in request
    assert "output_config" not in request
    assert "strict" not in request["tools"][0]


def test_fallbacks_use_the_beta_messages_endpoint():
    client = FakeClient(response())
    model = AnthropicModel(client=client, fallbacks="default")

    model.complete(system=None, messages=[], tools=[])

    assert client.messages.calls == []
    request = client.beta.messages.calls[0]
    assert request["betas"] == [FALLBACK_BETA]
    assert request["fallbacks"] == "default"


def test_refusal_raises_model_refusal_with_details():
    details = SimpleNamespace(category="copyright", explanation="not allowed")
    client = FakeClient(response(stop_reason="refusal", stop_details=details))
    model = AnthropicModel(client=client, fallbacks=None)

    with pytest.raises(ModelRefusal) as caught:
        model.complete(system=None, messages=[], tools=[])

    assert caught.value.category == "copyright"
    assert caught.value.explanation == "not allowed"
