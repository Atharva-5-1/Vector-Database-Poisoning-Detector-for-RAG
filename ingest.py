"""
ingest.py

Loads documents from a folder, chunks them, embeds them, and stores
them in a local Chroma vector database.

Usage:
    python ingest.py                        # ingest data/clean_docs only
    python ingest.py --include-poisoned      # also ingest data/poisoned_docs
    python ingest.py --reset                 # wipe the collection first
"""

import argparse
from pathlib import Path

import chromadb

from embeddings import embed_texts, chunk_text

DB_DIR = Path(__file__).parent / "chroma_db"
COLLECTION_NAME = "nimbuscloud_docs"


def get_client():
    return chromadb.PersistentClient(path=str(DB_DIR))


def get_collection(reset: bool = False):
    client = get_client()
    if reset:
        try:
            client.delete_collection(COLLECTION_NAME)
        except Exception:
            pass
    return client.get_or_create_collection(COLLECTION_NAME)


def ingest_folder(folder: Path, collection, source_label: str):
    files = sorted(folder.glob("*.txt"))
    total_chunks = 0
    for f in files:
        text = f.read_text(encoding="utf-8")
        chunks = chunk_text(text)
        embeddings = embed_texts(chunks)
        ids = [f"{f.stem}__{i}" for i in range(len(chunks))]
        metadatas = [
            {"source_file": f.name, "source_label": source_label, "chunk_index": i}
            for i in range(len(chunks))
        ]
        collection.add(
            ids=ids, embeddings=embeddings, documents=chunks, metadatas=metadatas
        )
        total_chunks += len(chunks)
        print(f"  ingested {f.name} ({len(chunks)} chunk(s))")
    return total_chunks


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--include-poisoned", action="store_true")
    parser.add_argument("--reset", action="store_true")
    args = parser.parse_args()

    collection = get_collection(reset=args.reset)

    clean_dir = Path(__file__).parent / "data" / "clean_docs"
    print(f"Ingesting clean docs from {clean_dir} ...")
    n_clean = ingest_folder(clean_dir, collection, "clean")

    n_poisoned = 0
    if args.include_poisoned:
        poisoned_dir = Path(__file__).parent / "data" / "poisoned_docs"
        print(f"\nIngesting poisoned docs from {poisoned_dir} ...")
        n_poisoned = ingest_folder(poisoned_dir, collection, "poisoned")

    print(
        f"\nDone. {n_clean} clean chunk(s), {n_poisoned} poisoned chunk(s) "
        f"in collection '{COLLECTION_NAME}'. Total: {collection.count()}"
    )


if __name__ == "__main__":
    main()
