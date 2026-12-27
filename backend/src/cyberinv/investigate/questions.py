"""Answer the reader's own questions about a finished case.

The rules are those of the report: every sentence names its proof, code checks the proof, and a
second model reads each sentence about the log next to it. A sentence that fails is left out. An
honest "I cannot tell" is a good answer.
"""

import asyncio
import re
from typing import Literal

from pydantic import BaseModel, Field

from cyberinv.investigate.agent import RULES, Investigator
from cyberinv.investigate.models import ModelsUnavailable
from cyberinv.investigate.story import Answered, Claim, Message, Repair
from cyberinv.investigate.tools import brief

MAX_QUESTIONS = 12  # per case, so one reader cannot use up the free quota
CALLS_EACH = 6
MAX_WORDS = 400
# "as seen in S1" means nothing to a reader, who sees the proof under the sentence.
ID = re.compile(r"[SEAP]\d+")
POINTS = re.compile(
    r",?\s*(?:\((?:see )?[SEAP]\d+(?:(?:,| and) ?[SEAP]\d+)*\)|\[[SEAP]\d+\]"
    r"|\b(?:as (?:seen|shown|described|noted) in|according to|see) "
    r"[SEAP]\d+(?:(?:,| and) ?[SEAP]\d+)*)"
)

GUIDE = f"""{RULES}

The report is finished. Now answer one question from the person whose system this is.
- Answer in the language of the question, in plain words, with 1 to 5 short sentences.
- Say the answer first. Start with yes or no only when that is what was asked.
  Then the reason, then what to do, if that helps.
- Three kinds of sentences, never mixed in one:
  About this case: needs the ids of clues or programs.
  Advice that the report already gives: needs its A id.
  General knowledge, such as what an attack is, how it works, what a group does, or how to repair
  or prevent something: needs the S id of a text that says it, and no clue id. Say it in general,
  not as if it happened here.
- Many questions are general, or describe something this log does not cover. Answer them from the
  S texts all the same. Say what it probably is, and only then that this log does not show it.
- When asked what to do, start with the first action of the report (A1).
- Ids belong in the proof, never in a sentence.
- Set cannot_tell only when the question is about this case and the log cannot show the answer. Use
  the sentences to say what it does show. A general question, or one about signs that this log does
  not cover, gets an answer from the S texts.
- If the S texts do not explain what the question is about, fill look_up with its technical name,
  such as "resource hijacking cryptomining" for a server that is suddenly slow, or a CVE number.
  Use general words, never names from the log. You then get other texts and answer again.
- Do not help to attack or hack back: set off_topic.
- Attacks, weaknesses, harmful programs, groups, security tools and protection are always on topic,
  also when they have nothing to do with this case. For anything else, set off_topic."""


class Sentence(BaseModel):
    text: str
    proof: list[str] = Field(description="Ids that prove exactly this sentence")


class Reply(BaseModel):
    result: Literal["answer", "cannot_tell", "off_topic"]
    sentences: list[Sentence]
    look_up: str = Field(description="Words to search for when a fact is missing, or empty")


class Questions:
    def __init__(self, investigator: Investigator, story: list[Message]) -> None:
        self.investigator = investigator
        self.asked = 0
        claims = [m for m in story if isinstance(m, Claim)]
        advice = [c for c in claims if c.section == "do"]
        actions = {f"A{n}": claim for n, claim in enumerate(advice, start=1)}
        investigator.board.actions = actions
        self._report = "\n".join(
            [f"- {c.text} [{', '.join(c.proof)}]" for c in claims if c.section != "do"]
            + ["What to do, in this order:"]
            + [f"- {c.text} [{key}]" for key, c in actions.items()]
        )
        self._repairs = "\n".join(
            f"- {m.action} {' '.join(m.steps)} Instead of: {m.before} write: {m.after} "
            f"To check: {m.check} [{m.source}]"
            for m in story
            if isinstance(m, Repair)
        )
        self._before: list[str] = []

    async def ask(self, question: str) -> list[Message]:
        """New messages for the page: the sources first, then the answer that uses them."""
        self.asked += 1
        who, board = self.investigator, self.investigator.board
        if who.models:
            who.models.budget = who.models.calls + CALLS_EACH
            who.models.patience = 3.0  # someone is waiting for this answer
        asked = brief(board.case.redactor.text(question), MAX_WORDS)
        found = (await asyncio.to_thread(who.tools.for_question, asked)).found
        try:
            reply = await self._reply(asked, found)
            if reply.look_up.strip() and reply.result != "off_topic":
                words = brief(reply.look_up, 80)
                more = [(await asyncio.to_thread(who.tools.for_question, words)).found]
                if who.tools.web:
                    who.tools.web.left = max(who.tools.web.left, 1)
                    more.append((await who.tools.search_web(words)).found)
                reply = await self._reply(asked, "\n".join([found, *more]))
        except ModelsUnavailable:
            return [Answered(question=asked, result="no_model", sentences=[])]
        if reply.result == "off_topic":
            return [Answered(question=asked, result="off_topic", sentences=[])]

        claims = [self._claim(sentence) for sentence in reply.sentences[:6]]
        kept, problems = await who.examine(claims, asked)
        place = {claim: n for n, claim in enumerate(claims)}
        for old, new in (await who.correct(problems, asked)).items():
            kept.append(new)
            place.setdefault(new, place[old])
        kept.sort(key=place.__getitem__)
        # The first sentence is the answer itself. The rest without it would mislead.
        answered = bool(kept) and place[kept[0]] == 0
        result = reply.result if answered else "cannot_tell"
        kept = [self._plain(claim) for claim in kept]
        self._before.append(f"Question: {asked}\nAnswer: {' '.join(c.text for c in kept)}")
        messages: list[Message] = []
        who.tell_sources(messages.append, [p for claim in kept for p in claim.proof])
        return [*messages, Answered(question=asked, result=result, sentences=kept)]

    def _claim(self, sentence: Sentence) -> Claim:
        # Models sometimes write the id into the sentence and forget it in the list.
        written = [key for part in POINTS.findall(sentence.text) for key in ID.findall(part)]
        proof = tuple(dict.fromkeys([*sentence.proof, *written]))
        advice = any(p.startswith("A") for p in proof) or all(p.startswith("S") for p in proof)
        text = POINTS.sub("", sentence.text)
        return Claim(section="do" if advice else "happened", text=text, proof=proof)

    def _plain(self, claim: Claim) -> Claim:
        """The reader sees the proof behind an action, not our number for it."""
        actions = self.investigator.board.actions
        proof = [q for p in claim.proof for q in (actions[p].proof if p in actions else (p,))]
        return claim.model_copy(update={"proof": tuple(dict.fromkeys(proof))})

    async def _reply(self, question: str, found: str) -> Reply:
        who = self.investigator
        if who.models is None:
            raise ModelsUnavailable
        repairs = self._repairs or "none"
        # Pages of the report. Those found for this question are listed in full below.
        known = [key for key in who.board.sources if f"[{key}]" not in found][-40:]
        sources = "\n".join(who.board.show(key) for key in known)
        return await who.models.ask_patiently(
            Reply,
            GUIDE,
            f"{who.evidence()}\n\nThe report:\n{self._report}"
            f"\n\nHow to repair it:\n{repairs}\n\nSources:\n{brief(sources, 3500)}"
            f"\n\nFound for this question:\n{found}\n\n"
            f"Earlier questions:\n{chr(10).join(self._before[-3:]) or 'none'}\n\n"
            f"The question: {question}\n"
            "Write every sentence in the language of that question.",
        )
