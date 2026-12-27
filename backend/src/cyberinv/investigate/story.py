"""The messages an investigation sends out, in order.

The 3D scene, the recordings and the tests all read this one format. A message is sent only
when something really happened, so the animation can never show made-up progress.
"""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

Stage = Literal["clues", "theories", "checks", "challenge", "report"]
Answer = Literal["yes", "probably", "no-sign", "not-enough"]
Section = Literal["happened", "resembles", "next", "do", "general"]
Priority = Literal["now", "soon", "later"]


class Reading(BaseModel):
    """Real progress while the log is being read."""

    type: Literal["reading"] = "reading"
    events: int


class Program(BaseModel):
    id: str
    name: str
    command: str
    line: int
    file: str = ""  # filled when several logs were sent together
    row: int = 0  # the line in that file
    parent: str
    host: int
    at: float  # place in time, 0 to 1
    flagged: bool


class Scene(BaseModel):
    """What the map needs before the story starts. The lights themselves are a separate file."""

    type: Literal["scene"] = "scene"
    title: str
    events: int
    flagged: int
    start: str | None
    end: str | None
    hosts: list[str]
    files: list[str] = []
    programs: list[Program]


type Phase = Literal["contain", "remove", "reset", "strengthen"]


class Remedy(BaseModel):
    """One official countermeasure with its steps, shown as a card in the repair plan."""

    type: Literal["remedy"] = "remedy"
    source: str
    name: str
    outcome: str
    steps: list[str]
    risk: str
    blocks: list[str]
    phase: Phase


class Repair(BaseModel):
    """How to close one weakness that the log points to, with an example in code."""

    type: Literal["repair"] = "repair"
    weakness: str  # a CWE id
    source: str
    action: str
    why: str
    steps: list[str]
    before: str
    after: str
    check: str  # how to see for yourself that it is closed
    proof: list[str]  # clue ids


class Failed(BaseModel):
    type: Literal["failed"] = "failed"
    reason: str


class StageStarted(BaseModel):
    type: Literal["stage"] = "stage"
    stage: Stage


class ClueFound(BaseModel):
    type: Literal["clue"] = "clue"
    id: str
    title: str
    weight: Literal["strong", "medium", "weak"]
    lines: list[int]
    file: str = ""
    row: int = 0
    count: int
    sample: str
    techniques: list[str]
    host: str
    at: str | None
    why: str
    process: str  # the program it belongs to, such as P3, or empty
    author: str


class SourceFound(BaseModel):
    type: Literal["source"] = "source"
    id: str
    title: str
    publisher: str
    url: str
    quote: str = ""


class TheoryFormed(BaseModel):
    type: Literal["theory"] = "theory"
    id: str  # a group id such as G0016
    name: str
    score: float
    shared: list[str]
    unmatched: list[str]
    names: dict[str, str]  # what each id in the two lists is called


class CheckStarted(BaseModel):
    type: Literal["check"] = "check"
    number: int
    tool: str
    question: str  # why the investigator looks here, in plain words
    about: list[str]  # ids of clues, techniques or groups the light should travel to


class CheckFinished(BaseModel):
    type: Literal["checked"] = "checked"
    number: int
    found: str
    links: list[tuple[str, str]] = []  # pairs of ids that turned out to be connected
    names: dict[str, str] = {}
    sources: list[str] = []


class TheoryJudged(BaseModel):
    type: Literal["judged"] = "judged"
    id: str
    verdict: Literal["fits", "unclear", "rejected"]
    reason: str
    supports: list[str]
    contradicts: list[str]


class Claim(BaseModel):
    model_config = ConfigDict(frozen=True)

    type: Literal["claim"] = "claim"
    section: Section
    text: str
    proof: tuple[str, ...]  # clue, process or source ids; empty only in the section "general"
    priority: Priority | None = None


class Finished(BaseModel):
    type: Literal["finished"] = "finished"
    answer: Answer
    summary: str
    unknown: list[str]
    dropped: int  # claims removed because their proof did not hold
    models: list[str]  # empty when no model was used
    limits: list[str]


class Answered(BaseModel):
    """A question the reader asked after the report, and the sentences that held."""

    type: Literal["answered"] = "answered"
    question: str
    result: Literal["answer", "cannot_tell", "off_topic", "no_model"]
    sentences: list[Claim]


Message = (
    Reading | Scene | Failed | Remedy | Repair
    | StageStarted | ClueFound | SourceFound | TheoryFormed | CheckStarted | CheckFinished
    | TheoryJudged | Claim | Finished | Answered
)  # fmt: skip
MESSAGE: TypeAdapter[Message] = TypeAdapter(Annotated[Message, Field(discriminator="type")])
