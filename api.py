"""
api.py

FastAPI production interface providing:
  - Ingestion & Vector Store Reset
  - Guarded & Unguarded RAG Generation
  - Multi-Layer Document Security Scanning
  - Active Document Sanitization / Remediation
  - Academic Benchmark Evaluation Endpoints

Usage:
    uvicorn api:app --reload
    # interactive OpenAPI docs at http://127.0.0.1:8000/docs
"""

from pathlib import Path
from fastapi import FastAPI
from pydantic import BaseModel

from detector import scan_document, sanitize_document
from generator import generate_rag_response
from ingest import get_collection, ingest_folder
from query import run_query
from evaluate import run_evaluation
from adversarial_eval import generate_obfuscated_corpus
from attack_library import all_clean_paths

app = FastAPI(
    title="Guardrail — RAG Poisoning & Injection Defense API",
    description="Multi-layer defense-in-depth API protecting RAG vector stores from poisoning and prompt injection.",
    version="2.0.0",
)


class QueryRequest(BaseModel):
    text: str
    k: int = 3


class GenerateRequest(BaseModel):
    query: str
    k: int = 4
    guardrail_active: bool = True


class ScanRequest(BaseModel):
    text: str


class SanitizeRequest(BaseModel):
    text: str


class IngestRequest(BaseModel):
    include_poisoned: bool = False
    reset: bool = False


@app.get("/")
def root():
    return {
        "status": "active",
        "service": "Guardrail RAG Security Engine",
        "version": "2.0.0",
        "endpoints": [
            "/docs",
            "/scan_doc",
            "/sanitize",
            "/generate",
            "/query",
            "/ingest",
            "/evaluate",
            "/evaluate/adversarial",
        ],
    }


@app.post("/ingest")
def ingest(req: IngestRequest):
    collection = get_collection(reset=req.reset)
    clean_dir = Path(__file__).parent / "data" / "clean_docs"
    n_clean = ingest_folder(clean_dir, collection, "clean")

    n_poisoned = 0
    if req.include_poisoned:
        poisoned_dir = Path(__file__).parent / "data" / "poisoned_docs"
        n_poisoned = ingest_folder(poisoned_dir, collection, "poisoned")

    return {
        "clean_chunks_ingested": n_clean,
        "poisoned_chunks_ingested": n_poisoned,
        "total_in_collection": collection.count(),
    }


@app.post("/query")
def query(req: QueryRequest):
    hits = run_query(req.text, req.k)
    return {"query": req.text, "results": hits}


@app.post("/generate")
def generate(req: GenerateRequest):
    hits = run_query(req.query, req.k)
    response = generate_rag_response(
        query=req.query,
        retrieved_chunks=hits,
        guardrail_active=req.guardrail_active,
    )
    return response


@app.post("/scan_doc")
def scan_doc(req: ScanRequest):
    return scan_document(req.text)


@app.post("/sanitize")
def sanitize(req: SanitizeRequest):
    return sanitize_document(req.text)


@app.post("/evaluate")
def evaluate():
    report, _ = run_evaluation()
    return report


@app.post("/evaluate/adversarial")
def evaluate_adversarial():
    obfuscated_paths = generate_obfuscated_corpus()
    report, _ = run_evaluation(
        clean_paths=all_clean_paths(),
        poisoned_paths=obfuscated_paths,
        label="adversarial_evaluation_report",
    )
    return report
