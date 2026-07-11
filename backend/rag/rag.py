"""
RAG retriever — imported by app.py, called once per "Get AI Insights" click.

Public API:
    get_cwe_context(cwe_id, fallback_text) -> str
    is_ready() -> bool
"""

import os, logging
import chromadb
from chromadb.utils.embedding_functions import SentenceTransformerEmbeddingFunction

logger = logging.getLogger(__name__)

RAG_DIR    = os.path.dirname(__file__)
CHROMA_DIR = os.path.join(RAG_DIR, "chroma_db")
COLLECTION = "cwe_knowledge_base"
EMBED_MODEL= "all-MiniLM-L6-v2"

# ── loaded once when Flask starts ─────────────────────────────────────────────
_collection = None
_ready      = False


def _load():
    global _collection, _ready

    if not os.path.exists(CHROMA_DIR):
        logger.warning(
            "RAG: chroma_db/ not found — run 'python rag/parse_cwe.py' "
            "then 'python rag/build_index.py' to enable RAG."
        )
        return

    try:
        ef = SentenceTransformerEmbeddingFunction(model_name=EMBED_MODEL)
        client      = chromadb.PersistentClient(path=CHROMA_DIR)
        _collection = client.get_collection(name=COLLECTION, embedding_function=ef)
        _ready      = True
        logger.info(f"RAG: ChromaDB loaded — {_collection.count()} CWE documents ready")
    except Exception as e:
        logger.error(f"RAG: failed to load ChromaDB — {e}")


def get_cwe_context(cwe_id=None, fallback_text: str = "") -> str:
    """
    Retrieves the most relevant CWE reference text for a finding.

    Strategy:
      1. If cwe_id is valid (> 0): query ChromaDB filtering by exact ID
         → gets the authoritative MITRE text for that specific CWE
      2. If cwe_id is missing/invalid: semantic search using finding's
         title + description as the query text
      3. If nothing found or ChromaDB not ready: return "" (AI still
         runs, just without RAG context)
    """
    if not _ready or _collection is None:
        return ""

    try:
        # ── PATH 1: exact CWE ID lookup ──────────────────────────────────────
        if cwe_id and int(cwe_id) > 0:
            results = _collection.get(
                ids     = [f"CWE-{cwe_id}"],
                include = ["documents"],
            )
            if results and results["documents"]:
                logger.debug(f"RAG: exact match for CWE-{cwe_id}")
                return results["documents"][0]

            logger.debug(f"RAG: CWE-{cwe_id} not in index, falling back to semantic search")

        # ── PATH 2: semantic search fallback ─────────────────────────────────
        if not fallback_text.strip():
            return ""

        results = _collection.query(
            query_texts = [fallback_text],
            n_results   = 1,             # top-1 most similar CWE
            include     = ["documents", "distances"],
        )

        if not results or not results["documents"] or not results["documents"][0]:
            return ""

        distance = results["distances"][0][0]
        # ChromaDB cosine distance: 0 = identical, 2 = opposite
        # skip if too dissimilar (threshold 1.0 means < 50% similar)
        if distance > 1.0:
            logger.debug(f"RAG: semantic match too weak (distance={distance:.3f}), skipping")
            return ""

        logger.debug(f"RAG: semantic match (distance={distance:.3f})")
        return results["documents"][0][0]

    except Exception as e:
        logger.error(f"RAG retrieval error: {e}")
        return ""


def is_ready() -> bool:
    return _ready


def collection_count() -> int:
    if _collection is None:
        return 0
    try:
        return _collection.count()
    except Exception:
        return 0


# auto-load when Flask imports this module
_load()
