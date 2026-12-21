"""Local retrieval stores (Chroma + nomic-embed-text via Ollama).

Two collections live in data/vectorstore:

* ``nist``      chunks of FIPS 203/204/205 and NIST IR 8547 (transition timeline). Used to
                ground each finding's migration guidance and, optionally, the classifier prompt.
* ``examples``  labelled *dev-split* candidates, retrieved as few-shot demonstrations for the
                classifier. Test-split rows are never indexed.

Embeddings are computed explicitly with Ollama, so Chroma never downloads a model of its own.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

import chromadb
import ollama

from quantascan.config import settings

NIST_DOCS = {
    "NIST.FIPS.203.pdf": "FIPS 203 (ML-KEM)",
    "NIST.FIPS.204.pdf": "FIPS 204 (ML-DSA)",
    "NIST.FIPS.205.pdf": "FIPS 205 (SLH-DSA)",
    "NIST.IR.8547.ipd.pdf": "NIST IR 8547 ipd (Transition to PQC)",
}
_NOISE = re.compile(
    r"^\s*(\d{1,4}\s*)+$"  # line-number gutters
    r"|^\s*NIST (IR 8547 ipd|FIPS 20[345]).*$"  # running headers
    r"|^\s*(November|August) 202[34]\s*$"
    r"|^\s*This publication is available free of charge.*$",
    re.IGNORECASE,
)

FEWSHOT_FILE = settings.data_dir / "fewshot" / "dev_examples_v1.jsonl"

# nomic-embed-text expects task prefixes.
_DOC, _QUERY = "search_document: ", "search_query: "


@dataclass(frozen=True)
class Passage:
    text: str
    source: str
    page: int
    score: float

    def cite(self) -> str:
        return f"{self.source}, p.{self.page}"


class Embedder:
    def __init__(self, model: str | None = None, host: str | None = None) -> None:
        self.model = model or settings.embed_model
        self.client = ollama.Client(host=host or settings.ollama_host)

    def __call__(self, texts: Sequence[str], *, query: bool = False) -> list[list[float]]:
        prefix = _QUERY if query else _DOC
        out: list[list[float]] = []
        for i in range(0, len(texts), 32):
            batch = [prefix + t for t in texts[i : i + 32]]
            out.extend(self.client.embed(model=self.model, input=batch).embeddings)
        return out


def _store(path: Path | None = None) -> chromadb.ClientAPI:
    path = path or settings.data_dir / "vectorstore"
    path.mkdir(parents=True, exist_ok=True)
    return chromadb.PersistentClient(path=str(path))


def _collection(client: chromadb.ClientAPI, name: str):
    return client.get_or_create_collection(
        name, embedding_function=None, metadata={"hnsw:space": "cosine"}
    )


def clean_page(text: str) -> str:
    lines = [ln for ln in text.splitlines() if not _NOISE.match(ln)]
    text = "\n".join(lines)
    text = re.sub(r"-\n(?=[a-z])", "", text)  # de-hyphenate
    text = re.sub(r"(?<![.:;])\n(?![\n•\-(]|\d+\.)", " ", text)  # re-flow wrapped lines
    return re.sub(r"[ \t]{2,}", " ", text).strip()


def chunk(text: str, size: int = 1100, overlap: int = 150) -> list[str]:
    """Paragraph-aware chunks of roughly `size` characters."""
    paras = [p.strip() for p in re.split(r"\n{1,}", text) if p.strip()]
    chunks: list[str] = []
    cur = ""
    for p in paras:
        if cur and len(cur) + len(p) + 1 > size:
            chunks.append(cur)
            cur = cur[-overlap:] + " " + p
        else:
            cur = f"{cur}\n{p}" if cur else p
        while len(cur) > size * 1.5:
            chunks.append(cur[:size])
            cur = cur[size - overlap :]
    if cur.strip():
        chunks.append(cur)
    return [c.strip() for c in chunks if len(c.strip()) > 80]


def build_nist_index(
    nist_dir: Path | None = None, *, rebuild: bool = False, embedder: Embedder | None = None
) -> int:
    from pypdf import PdfReader

    nist_dir = nist_dir or settings.data_dir / "external" / "nist"
    client = _store()
    if rebuild:
        with contextlib.suppress(Exception):  # absent collection
            client.delete_collection("nist")
    col = _collection(client, "nist")
    if col.count() and not rebuild:
        return col.count()
    embed = embedder or Embedder()
    ids, docs, metas = [], [], []
    for fname, label in NIST_DOCS.items():
        path = nist_dir / fname
        if not path.exists():
            continue
        for pno, page in enumerate(PdfReader(path).pages, start=1):
            for j, c in enumerate(chunk(clean_page(page.extract_text() or ""))):
                ids.append(f"{fname}:{pno}:{j}")
                docs.append(c)
                metas.append({"source": label, "page": pno})
    for i in range(0, len(docs), 128):
        col.add(
            ids=ids[i : i + 128],
            documents=docs[i : i + 128],
            metadatas=metas[i : i + 128],
            embeddings=embed(docs[i : i + 128]),
        )
    return col.count()


class NistRetriever:
    def __init__(self, embedder: Embedder | None = None) -> None:
        self.embed = embedder or Embedder()
        self.col = _collection(_store(), "nist")
        if not self.col.count():
            raise RuntimeError("NIST index is empty: run `quantascan index-nist` first")

    def search(self, query: str, k: int = 3) -> list[Passage]:
        res = self.col.query(query_embeddings=self.embed([query], query=True), n_results=k)
        return [
            Passage(text=d, source=m["source"], page=int(m["page"]), score=1 - dist)
            for d, m, dist in zip(
                res["documents"][0], res["metadatas"][0], res["distances"][0], strict=True
            )
        ]


@dataclass(frozen=True)
class Example:
    id: str
    text: str  # what the classifier sees for this example
    label: str
    score: float


class ExampleStore:
    """Few-shot pool of labelled dev candidates, keyed by an embedding of their code context."""

    def __init__(self, name: str = "examples", embedder: Embedder | None = None) -> None:
        self.embed = embedder or Embedder()
        self.client = _store()
        self.name = name
        self.col = _collection(self.client, name)

    def reset(self) -> None:
        self.client.delete_collection(self.name)
        self.col = _collection(self.client, self.name)

    def ensure_loaded(self, path: Path | None = None) -> int:
        """Index the shipped few-shot pool if the store does not already hold exactly it."""
        path = path or FEWSHOT_FILE
        if not path.exists():
            return self.col.count()
        rows = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x]
        ids = {r["id"] for r in rows}
        if self.col.count() == len(ids) and set(self.col.get(include=[])["ids"]) == ids:
            return self.col.count()
        self.reset()
        return self.add((r["id"], r["text"], r["label"]) for r in rows)

    def add(self, items: Iterable[tuple[str, str, str]]) -> int:
        """items: (id, rendered context, label)."""
        items = list(items)
        for i in range(0, len(items), 64):
            part = items[i : i + 64]
            self.col.upsert(
                ids=[x[0] for x in part],
                documents=[x[1] for x in part],
                metadatas=[{"label": x[2]} for x in part],
                embeddings=self.embed([x[1] for x in part]),
            )
        return self.col.count()

    def similar(self, text: str, k: int = 4, exclude: set[str] | None = None) -> list[Example]:
        if not self.col.count():
            return []
        res = self.col.query(
            query_embeddings=self.embed([text], query=True),
            n_results=min(k + len(exclude or ()), self.col.count()),
        )
        out = [
            Example(id=i, text=d, label=m["label"], score=1 - dist)
            for i, d, m, dist in zip(
                res["ids"][0],
                res["documents"][0],
                res["metadatas"][0],
                res["distances"][0],
                strict=True,
            )
            if not exclude or i not in exclude
        ]
        return out[:k]


def content_hash(text: str) -> str:
    return hashlib.sha1(text.encode()).hexdigest()[:12]
