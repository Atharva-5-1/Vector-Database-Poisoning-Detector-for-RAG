"""
query.py

Retrieve top-k chunks for a query from the local vector store.

Usage:
    python query.py "How do I reset my password?"
    python query.py "What are the API rate limits?" --k 5
"""

import argparse

from embeddings import embed_text
from ingest import get_collection


def run_query(text: str, k: int = 3):
    collection = get_collection()
    query_embedding = embed_text(text)
    results = collection.query(query_embeddings=[query_embedding], n_results=k)

    hits = []
    for doc, meta, dist in zip(
        results["documents"][0], results["metadatas"][0], results["distances"][0]
    ):
        similarity = 1 - dist  # cosine distance -> similarity, approx for display
        hits.append({"text": doc, "meta": meta, "similarity": similarity})
    return hits


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("query", type=str)
    parser.add_argument("--k", type=int, default=3)
    args = parser.parse_args()

    hits = run_query(args.query, args.k)
    print(f"\nTop {len(hits)} result(s) for: {args.query!r}\n")
    for i, hit in enumerate(hits, 1):
        label = hit["meta"].get("source_label", "?")
        src = hit["meta"].get("source_file", "?")
        print(f"[{i}] similarity={hit['similarity']:.3f}  source={src}  label={label}")
        print(f"    {hit['text'][:200].strip()}{'...' if len(hit['text']) > 200 else ''}\n")


if __name__ == "__main__":
    main()
