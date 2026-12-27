"""Which search finds the technique that a sentence from a real report describes?

Run from the backend folder: uv run python ../evals/search.py MODELS_FOLDER CACHE_FOLDER CISA_PAGES

Two kinds of questions. First, ATT&CK's sentences about what a group did, with its name removed.
Second, sentences from CISA advisories: other authors, another style, tagged by CISA itself.
A search never sees passages about the same actor or from the same report. Choices are made on the
tuning groups only.
"""

import hashlib
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from scipy import sparse

from cyberinv.desk import PACKAGED
from cyberinv.knowledge import snapshot
from cyberinv.knowledge.advisories import read_advisories
from cyberinv.knowledge.embed import PROMPT, Embedder

MODELS = {  # folder: (prompt for questions, average all tokens)
    "arctic-xs": (PROMPT, False), "bge-small": (PROMPT, False),
    "gte-small": ("", True), "arctic-s": (PROMPT, False),
}  # fmt: skip
SAMPLE, NEAR, RRF, DEEP = 1000, 30, 60, 50
WORD = re.compile(r"[a-z0-9]+")


def number(text: str) -> int:
    return int(hashlib.md5(text.encode(), usedforsecurity=False).hexdigest(), 16)


def words(text: str) -> list[str]:
    return [w[:-1] if len(w) > 3 and w.endswith("s") else w for w in WORD.findall(text.lower())]


class Keywords:
    """BM25, the ranking that Neo4j's full-text index uses too."""

    def __init__(self, texts: list[str]) -> None:
        counts = [Counter(words(text)) for text in texts]
        self.terms = {t: i for i, t in enumerate(sorted({t for c in counts for t in c}))}
        size = np.array([sum(c.values()) for c in counts], float)
        rows, columns, values = [], [], []
        for row, count in enumerate(counts):
            for term, n in count.items():
                rows.append(row)
                columns.append(self.terms[term])
                values.append(n * 2.2 / (n + 1.2 * (0.25 + 0.75 * size[row] / size.mean())))
        table = sparse.csr_matrix((values, (rows, columns)), (len(texts), len(self.terms)))
        seen = np.bincount(columns, minlength=len(self.terms))
        self.rarity = np.log(1 + (len(texts) - seen + 0.5) / (seen + 0.5))
        self.table = table.T.tocsr()

    def score(self, text: str) -> np.ndarray:
        found = [self.terms[w] for w in set(words(text)) if w in self.terms]
        return np.asarray(self.table[found].T @ self.rarity[found]).ravel()


def order(scores: np.ndarray) -> np.ndarray:
    return np.argsort(-scores, kind="stable")


def fuse(*lists: np.ndarray, size: int) -> np.ndarray:
    """Reciprocal rank fusion: scores of different searches cannot be compared, ranks can."""
    total = np.zeros(size)
    for ranked in lists:
        total[ranked[:DEEP]] += 1 / (RRF + 1 + np.arange(len(ranked[:DEEP])))
    return order(total)


def main() -> None:
    models, cache = Path(sys.argv[1]), Path(sys.argv[2])
    cache.mkdir(parents=True, exist_ok=True)
    known = snapshot.read(PACKAGED / "knowledge.json.gz")
    steps = [n for n in known.nodes.values() if n.kind == "Technique"]
    place = {n.id: i for i, n in enumerate(steps)}
    above: dict[str, list[str]] = defaultdict(list)
    for e in known.edges:
        if e.kind in ("PART_OF", "SERVES") and e.start in place and e.end in known.nodes:
            above[e.start].append(known.nodes[e.end].name)
    plain = [f"{n.name}. {n.description}" for n in steps]
    rich = [f"{n.name} ({', '.join(above[n.id])}). {n.description}" for n in steps]

    edges = [e for e in known.edges if e.kind == "USES" and len(e.description) > 40
             and known.current(e.end) in place and e.start in known.nodes]  # fmt: skip
    texts, target, actor, pages = [], [], [], []
    cited_pages = {s.url for e in edges for s in e.sources}
    names = "|".join(re.escape(n.name) for n in steps)
    bracketed = re.compile(rf"\s*\([^()]*(?:{names})[^()]*\)")  # the answer, written by CISA
    for e in edges:
        who = known.nodes[e.start]
        text = e.description
        for name in sorted({who.name, *who.aliases}, key=len, reverse=True):
            text = re.sub(rf"(?<!\w){re.escape(name)}(?!\w)", "the intruder", text)
        texts.append(text)
        target.append(place[known.current(e.end)])
        actor.append(e.start)
        pages.append({s.url for s in e.sources})
    # CISA sentences are questions only. They are never searched here.
    reports = read_advisories(Path(sys.argv[3]), known)
    passages = len(texts)
    for e in reports.edges:
        if e.kind == "DESCRIBES":
            texts.append(bracketed.sub("", e.description))
            target.append(place[e.end])
            actor.append(e.start)
            pages.append({page for page in cited_pages if e.start.lower() in page.lower()})
    goal, who_did = np.array(target), np.array(actor)
    by_page, by_text = defaultdict(list), defaultdict(list)
    for i, cited in enumerate(pages):
        by_text[texts[i]].append(i)
        for url in cited:
            by_page[url].append(i)
    print(f"{len(steps)} techniques, {passages} passages")

    questions = {"tuning": [], "test": [], "CISA tuning": [], "CISA test": []}
    for i in sorted(
        (i for i, a in enumerate(actor) if a[0] == "G"), key=lambda i: number(texts[i])
    ):
        half = questions["test" if number(actor[i]) % 2 else "tuning"]
        if len(half) < SAMPLE:
            half.append(i)

    for i in range(passages, len(texts)):
        questions["CISA test" if number(actor[i]) % 2 else "CISA tuning"].append(i)

    # A step on the graph: from a technique to the actors that use it, then to their techniques.
    actors = {a: n for n, a in enumerate(sorted(set(actor[:passages])))}
    spots = ([actors[a] for a in actor[:passages]], goal[:passages])
    uses = sparse.csr_matrix((np.ones(passages), spots), (len(actors), len(steps)))
    uses.data[:] = 1
    onward = uses.multiply(1 / np.maximum(uses.sum(axis=1), 1)).tocsr()
    back = uses.T.multiply(1 / np.maximum(uses.T.sum(axis=1), 1)).tocsr()

    def wander(ranked: np.ndarray) -> np.ndarray:
        """Personalized PageRank that starts from the ten best results."""
        start = np.zeros(len(steps))
        start[ranked[:10]] = 1 / (RRF + 1 + np.arange(10))
        start /= start.sum()
        now = start
        for _ in range(10):
            now = 0.5 * start + 0.5 * (onward.T @ (back.T @ now))
        return order(now)

    def by_passage(scores: np.ndarray, i: int) -> np.ndarray:
        """Follow the link from the nearest passages to the technique each one describes."""
        scores = scores.copy()
        scores[who_did[:passages] == actor[i]] = -1
        same = [n for url in pages[i] for n in by_page[url]] + by_text[texts[i]]
        scores[[n for n in same if n < passages]] = -1
        near = np.argpartition(-scores, NEAR)[:NEAR]
        return order(np.bincount(goal[:passages][near], np.maximum(scores[near], 0), len(steps)))

    word_steps, word_passages = Keywords(rich), Keywords(texts[:passages])
    ranks: dict[str, dict[str, list[int]]] = {half: defaultdict(list) for half in questions}
    vectors = {}
    asked = sorted({i for chosen in questions.values() for i in chosen})
    for name, (prompt, mean) in MODELS.items():
        if not (models / name / "tokenizer.json").exists():
            continue
        model = Embedder(models / name, prompt, mean, threads=6)

        def stored(what: str, content: list[str], model: Embedder = model, name: str = name):
            mark = hashlib.md5("\n".join(content).encode(), usedforsecurity=False).hexdigest()[:8]
            file = cache / f"{name}-{what}-{mark}.npy"
            if not file.exists():
                start = time.perf_counter()
                np.save(file, model.texts(content))
                print(f"{name}: {len(content) / (time.perf_counter() - start):.0f} {what} a second")
            return np.load(file)

        vectors[name] = {
            "plain": stored("techniques", plain),
            "rich": stored("techniques", rich),
            "passages": stored("passages", texts[:passages]),
            "questions": stored("questions", [prompt + texts[i] for i in asked]),
            "at": {i: n for n, i in enumerate(asked)},
        }

    for v in vectors.values():  # all at once, which is far quicker than one by one
        for what in ("plain", "rich", "passages"):
            v[what] = v["questions"] @ v[what].T
    for half, chosen in questions.items():
        for i in chosen:
            keys = order(word_steps.score(texts[i]))
            key_passages = by_passage(word_passages.score(texts[i]), i)
            found = {"keywords": keys, "keywords, passages": key_passages}
            for name, v in vectors.items():
                q = v["at"][i]
                near, near_rich = order(v["plain"][q]), order(v["rich"][q])
                walk = by_passage(v["passages"][q], i)
                found |= {
                    f"{name}": near, f"{name}, with graph context": near_rich,
                    f"{name} + keywords": fuse(near_rich, keys, size=len(steps)),
                    f"{name}, passages": walk,
                    f"{name}, passages + keywords": fuse(walk, key_passages, size=len(steps)),
                    f"{name}, passages + keywords + names": fuse(
                        walk, key_passages, keys, size=len(steps)
                    ),
                    f"{name}, everything": fuse(
                        walk, key_passages, near_rich, keys, size=len(steps)
                    ),
                }  # fmt: skip
            found["arctic-xs, everything, then PageRank"] = wander(found["arctic-xs, everything"])
            for method, ranked in found.items():
                ranks[half][method].append(int(np.where(ranked == goal[i])[0][0]) + 1)

    def tuned(method: str) -> float:
        """Both styles of writing count the same, whatever their number of sentences."""
        halves = (ndcg(ranks[half][method]).mean() for half in ("tuning", "CISA tuning"))
        return float(np.mean(list(halves)))

    best = sorted(ranks["tuning"], key=lambda method: -tuned(method))
    sizes = ", ".join(f"{half} {len(chosen)}" for half, chosen in questions.items())
    print(f"Questions: {sizes}. Scores: nDCG@10 (95% interval), right at first, right in the top 5")
    print(f"{'':40}{'tuning':>7} | {'test':^34} | {'CISA test':^34}")
    for method in best:
        row = f"{method:40}{tuned(method):7.3f}"
        for half in ("test", "CISA test"):
            row += f" | {summary(ranks[half][method], [actor[i] for i in questions[half]])}"
        print(row)


def summary(found: list[int], actors: list[str]) -> str:
    """Sentences about one actor are alike, so the interval resamples whole actors."""
    gained, r, who, chance = (
        ndcg(found),
        np.array(found),
        np.array(actors),
        np.random.default_rng(0),
    )
    split = [gained[who == a] for a in np.unique(who)]
    means = [
        np.concatenate([split[j] for j in chance.integers(len(split), size=len(split))]).mean()
        for _ in range(500)
    ]
    low, high = np.percentile(means, [2.5, 97.5])
    first, five = (r == 1).mean(), (r <= 5).mean()
    return f"{gained.mean():.3f} ({low:.3f}-{high:.3f}) {first:6.1%} {five:6.1%}"


def ndcg(ranks: list[int]) -> np.ndarray:
    r = np.array(ranks)
    return np.where(r <= 10, 1 / np.log2(r + 1), 0)


if __name__ == "__main__":
    main()
