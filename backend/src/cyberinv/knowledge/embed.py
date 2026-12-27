"""Turn text into vectors on the CPU, with a small ONNX model and no outside service."""

from collections.abc import Sequence
from pathlib import Path

import numpy as np
import onnxruntime as ort
from numpy.typing import NDArray
from tokenizers import Padding, Tokenizer, Truncation

Vectors = NDArray[np.float32]
Small = NDArray[np.int8]
# What snowflake-arctic-embed was trained to see before a question.
PROMPT = "Represent this sentence for searching relevant passages: "
MAX_TOKENS, BATCH, DIMENSIONS = 256, 32, 384


def shrink(vectors: Vectors) -> Small:
    """One byte per number instead of four. Only the direction matters for the search."""
    return np.round(vectors * 127).astype(np.int8)


class Embedder:
    """`prompt` goes before a question, never before a stored text, as the models expect."""

    def __init__(self, folder: Path, prompt: str = "", mean: bool = False, threads: int = 2):
        options = ort.SessionOptions()
        options.intra_op_num_threads = threads
        options.enable_cpu_mem_arena = False  # gives memory back after a large batch
        model = next(folder.glob("*.onnx"))
        self._session = ort.InferenceSession(str(model), options, ["CPUExecutionProvider"])
        self._inputs = {i.name for i in self._session.get_inputs()}
        tokenizer = Tokenizer.from_file(folder / "tokenizer.json")
        tokenizer.truncation, tokenizer.padding = Truncation(MAX_TOKENS), Padding()
        self._tokens = tokenizer.compile()
        self._prompt, self._mean = prompt, mean

    def texts(self, texts: Sequence[str]) -> Vectors:
        # Texts of similar length together, so little time goes into padding.
        order = sorted(range(len(texts)), key=lambda i: len(texts[i]))
        parts = [
            self._run([texts[i] for i in order[start : start + BATCH]])
            for start in range(0, len(order), BATCH)
        ]
        found = np.concatenate(parts) if parts else np.zeros((0, 0), np.float32)
        result = np.empty_like(found)
        result[order] = found
        return result

    def question(self, text: str) -> Vectors:
        vector: Vectors = self._run([self._prompt + text])[0]
        return vector

    def _run(self, texts: list[str]) -> Vectors:
        encoded = self._tokens.encode_batch(texts)
        ids = np.array([e.ids for e in encoded], np.int64)
        mask = np.array([e.attention_mask for e in encoded], np.int64)
        given = {"input_ids": ids, "attention_mask": mask, "token_type_ids": np.zeros_like(ids)}
        [hidden, *_] = self._session.run(
            None, {name: value for name, value in given.items() if name in self._inputs}
        )
        if self._mean:
            weight = mask[..., None]
            vectors = (hidden * weight).sum(axis=1) / weight.sum(axis=1)
        else:
            vectors = hidden[:, 0]
        length = np.linalg.norm(vectors, axis=1, keepdims=True)
        return np.asarray(vectors / length, np.float32)
