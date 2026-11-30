"""
embeddings.py

Single shared place for loading the embedding model and chunking text,
so every module (ingest, detectors, train) embeds things the same way.
"""

from functools import lru_cache

MODEL_NAME = "all-MiniLM-L6-v2"


@lru_cache(maxsize=1)
def get_model():
    """Lazy-load and cache the sentence-transformers model."""
    from sentence_transformers import SentenceTransformer

    return SentenceTransformer(MODEL_NAME)


def embed_texts(texts):
    """Embed a list of strings, returns a list of float vectors."""
    model = get_model()
    return model.encode(list(texts), show_progress_bar=False).tolist()


def embed_text(text):
    return embed_texts([text])[0]


def chunk_text(text, max_words=120, overlap=20):
    """Simple word-count based chunker with overlap."""
    words = text.split()
    if len(words) <= max_words:
        return [text.strip()]

    chunks = []
    start = 0
    while start < len(words):
        end = min(start + max_words, len(words))
        chunks.append(" ".join(words[start:end]))
        if end == len(words):
            break
        start = end - overlap
    return chunks
