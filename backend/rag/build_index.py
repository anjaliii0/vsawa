"""
STEP 3 — Run ONCE after parse_cwe.py to populate ChromaDB.

Usage (from backend/ folder, venv active):
    python rag/build_index.py

What this does:
    1. Creates a persistent ChromaDB database at  rag/chroma_db/
    2. Creates a collection called "cwe_knowledge_base"
    3. Loads all chunks from cwe_chunks.json
    4. Adds every chunk as a ChromaDB document — ChromaDB automatically
       generates and stores embeddings using sentence-transformers
       (model: all-MiniLM-L6-v2, ~80 MB, downloaded once on first run)

After this runs, Flask loads the ChromaDB at startup and queries it
per-finding to retrieve authoritative CWE context for the AI prompt.
"""

import os, json
import chromadb
from chromadb.utils.embedding_functions import SentenceTransformerEmbeddingFunction

RAG_DIR     = os.path.dirname(__file__)
CHUNKS_FILE = os.path.join(RAG_DIR, "cwe_chunks.json")
CHROMA_DIR  = os.path.join(RAG_DIR, "chroma_db")
COLLECTION  = "cwe_knowledge_base"
EMBED_MODEL = "all-MiniLM-L6-v2"
BATCH_SIZE  = 50   # insert in batches so memory stays low


def build():
    # ── load chunks ──────────────────────────────────────────────────────────
    if not os.path.exists(CHUNKS_FILE):
        print(f"ERROR: {CHUNKS_FILE} not found. Run parse_cwe.py first.")
        return

    with open(CHUNKS_FILE, encoding="utf-8") as f:
        chunks = json.load(f)
    print(f"Loaded {len(chunks)} CWE chunks from {CHUNKS_FILE}")

    # ── set up ChromaDB persistent client ────────────────────────────────────
    print(f"\nOpening ChromaDB at: {CHROMA_DIR}")
    client = chromadb.PersistentClient(path=CHROMA_DIR)

    # embedding function — ChromaDB calls this automatically on .add() and .query()
    print(f"Loading embedding model '{EMBED_MODEL}' …")
    print("  (First run: downloads ~80 MB model. Subsequent runs load from cache.)")
    ef = SentenceTransformerEmbeddingFunction(model_name=EMBED_MODEL)

    # delete old collection if rebuilding so we start clean
    existing = [c.name for c in client.list_collections()]
    if COLLECTION in existing:
        print(f"  Deleting existing '{COLLECTION}' collection (rebuilding fresh)")
        client.delete_collection(COLLECTION)

    collection = client.create_collection(
        name=COLLECTION,
        embedding_function=ef,
        metadata={"hnsw:space": "cosine"},   # use cosine similarity (best for text)
    )
    print(f"  Created collection: '{COLLECTION}'")

    # ── insert in batches ────────────────────────────────────────────────────
    print(f"\nInserting {len(chunks)} documents into ChromaDB …")
    print("  (ChromaDB embeds each document automatically — takes 2-5 min on CPU)")

    total = 0
    for i in range(0, len(chunks), BATCH_SIZE):
        batch = chunks[i : i + BATCH_SIZE]

        collection.add(
            ids        = [c["cwe_id"] for c in batch],        # e.g. "CWE-79"
            documents  = [c["text"]   for c in batch],        # full text, gets embedded
            metadatas  = [{"name": c["name"], "cwe_id": c["cwe_id"]} for c in batch],
        )
        total += len(batch)
        print(f"  [{total}/{len(chunks)}] inserted …", end="\r")

    print(f"\n  All {total} documents inserted.")
    print(f"  ChromaDB count: {collection.count()}")
    print(f"\nDone. ChromaDB saved at: {CHROMA_DIR}")
    print("Restart Flask — it will load this automatically.")


if __name__ == "__main__":
    build()
