"""Ask a language model for a structured answer: Gemini first, Groq if that fails.

Free tiers are small, so every answer is cached and each case has a fixed number of calls.
If no model can answer, the caller gets ModelsUnavailable and finishes without one.
"""

import asyncio
import hashlib
import json
import logging
import math
import time
from collections.abc import Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, TypeVar

import httpx
from pydantic import BaseModel, SecretStr, ValidationError

from cyberinv.config import Settings

log = logging.getLogger(__name__)
Answer = TypeVar("Answer", bound=BaseModel)

GEMINI = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
GROQ = "https://api.groq.com/openai/v1/chat/completions"
LONGEST_WAIT = 20.0  # seconds; a longer wait means the quota is gone, so move on
MAX_OUTPUT = 4000
A_MINUTE = 65.0  # free limits are counted per minute, so a model is back after this
REFUSED = {401: 3600, 403: 3600, 404: 3600}  # seconds without this model, by its reply


class ModelsUnavailable(Exception):
    """No model could answer. The case continues with rules and the graph alone."""


class BudgetSpent(ModelsUnavailable):
    """This case has used all its model calls."""


class _Busy(Exception):
    def __init__(self, wait: float) -> None:
        self.wait = wait


@dataclass(frozen=True, slots=True)
class Provider:
    kind: Literal["gemini", "groq"]
    model: str
    key: SecretStr


def providers(settings: Settings) -> list[Provider]:
    found = []
    if settings.gemini_api_key.get_secret_value():
        found += [
            Provider("gemini", name, settings.gemini_api_key) for name in settings.gemini_models
        ]
    if settings.groq_api_key.get_secret_value():
        found += [Provider("groq", name, settings.groq_api_key) for name in settings.groq_models]
    return found


def strict_schema(model: type[BaseModel]) -> dict[str, Any]:
    """The schema with references written out and every field required, as both APIs accept."""
    whole = model.model_json_schema()
    shared = whole.pop("$defs", {})

    def tidy(node: Any) -> Any:
        if isinstance(node, list):
            return [tidy(item) for item in node]
        if not isinstance(node, dict):
            return node
        if "$ref" in node:
            return tidy(shared[node["$ref"].rsplit("/", 1)[-1]])
        clean = {
            key: tidy(value)
            for key, value in node.items()
            if key not in ("default", "title") or isinstance(value, dict)
        }
        if clean.get("type") == "object" and "properties" in clean:
            clean["required"] = list(clean["properties"])
            clean["additionalProperties"] = False
        return clean

    result: dict[str, Any] = tidy(whole)
    return result


@dataclass(slots=True)
class Models:
    chain: Sequence[Provider]
    client: httpx.AsyncClient
    cache: Path | None = None
    budget: int = 16
    calls: int = 0
    used: list[str] = field(default_factory=list)  # which model gave each answer
    patience: float = LONGEST_WAIT
    resting: dict[str, float] = field(default_factory=dict)  # model -> when it may be asked again
    slow: set[str] = field(default_factory=set)  # did not answer in time, so ask them last

    async def ask(
        self, answer: type[Answer], system: str, question: str, *, other: bool = False
    ) -> Answer:
        """`other` starts with another company's model, so that it can check the first one."""
        schema = strict_schema(answer)
        chain = _others_first(self.chain) if other else list(self.chain)
        stored = self._stored(chain, system, question, schema)
        if stored and (saved := _kept(stored)):
            with suppress(ValidationError):
                known = answer.model_validate(saved["answer"])
                self.used.append(saved["model"])
                return known

        for provider in sorted(chain, key=lambda p: p.model in self.slow):
            if self.resting.get(provider.model, 0) > time.monotonic():
                continue
            for attempt in range(2):
                if self.calls >= self.budget:
                    raise BudgetSpent
                self.calls += 1
                try:
                    text = await self._send(provider, system, question, schema)
                    result = answer.model_validate_json(text)
                except _Busy as busy:
                    if attempt or busy.wait > self.patience:
                        self.resting[provider.model] = time.monotonic() + busy.wait
                        break
                    await asyncio.sleep(busy.wait)
                except (httpx.HTTPError, ValidationError, KeyError, IndexError) as error:
                    # Only the kind of error: messages can contain log text.
                    log.warning("%s failed: %s", provider.model, type(error).__name__)
                    if isinstance(error, httpx.TimeoutException):
                        self.slow.add(provider.model)
                    if isinstance(error, httpx.HTTPStatusError):
                        # A refused key stays refused. Asking again would only use up the budget.
                        rest = REFUSED.get(error.response.status_code, 60)
                        self.resting[provider.model] = time.monotonic() + rest
                    break
                else:
                    self.used.append(provider.model)
                    if stored:
                        saved = {"model": provider.model, "answer": result.model_dump(mode="json")}
                        _keep(stored, saved)
                    return result
        raise ModelsUnavailable

    async def ask_patiently(
        self, answer: type[Answer], system: str, question: str, *, other: bool = False
    ) -> Answer:
        """Wait once for a model that is only resting for a moment, instead of giving up."""
        try:
            return await self.ask(answer, system, question, other=other)
        except BudgetSpent:
            raise
        except ModelsUnavailable:
            now = time.monotonic()
            rests = [self.resting[p.model] - now for p in self.chain if p.model in self.resting]
            wait = max(0.0, min(rests, default=math.inf))
            if wait > A_MINUTE:
                raise
            await asyncio.sleep(wait + 0.1)
            return await self.ask(answer, system, question, other=other)

    def _stored(
        self, chain: list[Provider], system: str, question: str, schema: dict[str, Any]
    ) -> Path | None:
        if self.cache is None:
            return None
        text = json.dumps([[p.model for p in chain], system, question, schema])
        return self.cache / f"{hashlib.sha256(text.encode()).hexdigest()}.json"

    async def _send(
        self, provider: Provider, system: str, question: str, schema: dict[str, Any]
    ) -> str:
        key = provider.key.get_secret_value()
        body: dict[str, Any]
        if provider.kind == "gemini":
            url, headers = GEMINI.format(model=provider.model), {"x-goog-api-key": key}
            body = {
                "systemInstruction": {"parts": [{"text": system}]},
                "contents": [{"role": "user", "parts": [{"text": question}]}],
                "generationConfig": {
                    "responseMimeType": "application/json",
                    "responseJsonSchema": schema,
                    "maxOutputTokens": MAX_OUTPUT,
                },
            }
        else:
            url, headers = GROQ, {"Authorization": f"Bearer {key}"}
            body = {
                "model": provider.model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": question},
                ],
                "max_completion_tokens": MAX_OUTPUT,
                "reasoning_effort": "low",
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {"name": "answer", "strict": True, "schema": schema},
                },
            }
        reply = await self.client.post(url, headers=headers, json=body)
        if reply.status_code in (429, 503):
            raise _Busy(_wait(reply))
        reply.raise_for_status()
        data = reply.json()
        if provider.kind == "gemini":
            parts = data["candidates"][0]["content"]["parts"]
            return "".join(part.get("text", "") for part in parts if not part.get("thought"))
        return str(data["choices"][0]["message"]["content"])


def _kept(path: Path) -> dict[str, Any] | None:
    try:
        saved = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return saved if isinstance(saved, dict) and {"model", "answer"} <= saved.keys() else None


def _keep(path: Path, saved: dict[str, Any]) -> None:
    """Keeping answers saves quota. A case must never fail because it is not possible."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(saved, ensure_ascii=False), encoding="utf-8")
    except OSError as error:
        log.warning("Answers cannot be kept: %s", type(error).__name__)


def _others_first(chain: Sequence[Provider]) -> list[Provider]:
    """The model that wrote a sentence comes last when somebody has to check it."""
    writer = chain[0].kind if chain else ""
    family = [p for p in chain if p.kind == writer]
    return [p for p in chain if p.kind != writer] + family[::-1]


def _wait(reply: httpx.Response) -> float:
    """How long the service asks us to wait, from the header or Gemini's error details."""
    if header := reply.headers.get("retry-after"):
        try:
            return float(header)
        except ValueError:
            return LONGEST_WAIT + 1
    try:
        for detail in reply.json()["error"]["details"]:
            if "retryDelay" in detail:
                return float(str(detail["retryDelay"]).rstrip("s"))
    except (ValueError, KeyError, TypeError):
        pass
    return 2.0 if reply.status_code == 503 else LONGEST_WAIT + 1
