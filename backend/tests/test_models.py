import json
from typing import Literal

import httpx
import pytest
from pydantic import BaseModel, SecretStr

from cyberinv.investigate.models import (
    BudgetSpent,
    Models,
    ModelsUnavailable,
    Provider,
    _others_first,
    strict_schema,
)


class Point(BaseModel):
    clue: str
    side: Literal["for", "against"] = "for"


class Verdict(BaseModel):
    title: str
    points: list[Point]


GOOD = {"title": "ok", "points": [{"clue": "E1", "side": "against"}]}
CHAIN = [Provider("gemini", "g", SecretStr("key-one")), Provider("groq", "q", SecretStr("key-two"))]


def gemini(answer) -> httpx.Response:
    text = answer if isinstance(answer, str) else json.dumps(answer)
    return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": text}]}}]})


def groq(answer) -> httpx.Response:
    return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(answer)}}]})


def models(handler, **options) -> Models:
    return Models(CHAIN, httpx.AsyncClient(transport=httpx.MockTransport(handler)), **options)


async def test_uses_groq_when_gemini_has_no_quota_left():
    def handler(request):
        if "googleapis" in request.url.host:
            return httpx.Response(429, json={"error": {"details": [{"retryDelay": "3600s"}]}})
        return groq(GOOD)

    asked = models(handler)
    assert (await asked.ask(Verdict, "s", "q")).points[0].side == "against"
    assert asked.used == ["q"] and asked.calls == 2


async def test_waits_briefly_when_asked_to():
    replies = iter([httpx.Response(429, headers={"retry-after": "0"}), gemini(GOOD)])
    asked = models(lambda _: next(replies))
    await asked.ask(Verdict, "s", "q")
    assert asked.used == ["g"]


async def test_an_answer_in_the_wrong_shape_is_not_accepted():
    def handler(request):
        return gemini({"title": 3}) if "googleapis" in request.url.host else groq(GOOD)

    asked = models(handler)
    await asked.ask(Verdict, "s", "q")
    assert asked.used == ["q"]


async def test_says_so_when_nobody_can_answer_and_never_logs_keys(caplog):
    with pytest.raises(ModelsUnavailable):
        await models(lambda _: httpx.Response(500, text="key-one")).ask(Verdict, "s", "q")
    assert "key-" not in caplog.text


async def test_stops_at_the_budget():
    asked = models(lambda _: gemini(GOOD), budget=1)
    await asked.ask(Verdict, "s", "one")
    with pytest.raises(BudgetSpent):
        await asked.ask(Verdict, "s", "two")


async def test_the_same_question_is_only_paid_for_once(tmp_path):
    asked = models(lambda _: gemini(GOOD), cache=tmp_path)
    assert await asked.ask(Verdict, "s", "q") == await asked.ask(Verdict, "s", "q")
    assert asked.calls == 1


def test_schema_suits_strict_mode():
    schema = strict_schema(Verdict)
    assert "$ref" not in json.dumps(schema)
    assert "title" in schema["properties"]  # a field called title is not a schema title
    point = schema["properties"]["points"]["items"]
    assert point["required"] == ["clue", "side"] and point["additionalProperties"] is False


async def test_a_model_that_hangs_is_asked_last_from_then_on():
    asked = []

    def handler(request):
        asked.append(request.url.host)
        if "google" in request.url.host:
            raise httpx.ReadTimeout("slow")
        return httpx.Response(200, json=groq_reply)

    groq_reply = {"choices": [{"message": {"content": '{"word": "yes"}'}}]}

    class Word(BaseModel):
        word: str

    chain = [Provider("gemini", "a", SecretStr("k")), Provider("groq", "b", SecretStr("k"))]
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    models = Models(chain, client)
    await models.ask(Word, "s", "one")
    await models.ask(Word, "s", "two")
    assert [host.split(".")[-2] for host in asked] == ["googleapis", "groq", "groq"]


async def test_a_model_without_quota_is_not_asked_again_until_it_may_be():
    asked = []

    def handler(request):
        asked.append(request.url.host)
        if "google" in request.url.host:
            return httpx.Response(429, headers={"retry-after": "300"})
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"word": "yes"}'}}]})

    class Word(BaseModel):
        word: str

    chain = [Provider("gemini", "a", SecretStr("k")), Provider("groq", "b", SecretStr("k"))]
    models = Models(chain, httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    for question in ("one", "two"):
        await models.ask(Word, "s", question)
    assert len(asked) == 3


def test_a_sentence_is_checked_by_another_company_first_and_its_writer_last():
    key = SecretStr("k")
    names = (("gemini", "lite"), ("gemini", "flash"), ("groq", "big"), ("groq", "small"))
    chain = [Provider(kind, name, key) for kind, name in names]
    assert [p.model for p in _others_first(chain)] == ["big", "small", "flash", "lite"]
