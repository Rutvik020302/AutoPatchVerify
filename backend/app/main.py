
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from .benchmark import CASES
from .schemas import VerifyRequest, VerifyResponse
from .verifier import verify

app = FastAPI(
    title="AutoPatchVerify API",
    version="0.1.0",
    description="Static research prototype for AI-generated security patch verification."
)

# Allow local development and deployed Vercel frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "https://auto-patch-verify.vercel.app",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root():
    return {
        "project": "AutoPatchVerify",
        "status": "running",
        "docs": "/docs"
    }


@app.get("/api/cases")
def list_cases():
    return [
        {
            **{
                k: c[k]
                for k in (
                    "id",
                    "title",
                    "category",
                    "description",
                    "vulnerability",
                    "original"
                )
            },
            "candidates": [
                {
                    k: x[k]
                    for k in ("id", "label", "source")
                }
                for x in c["candidates"]
            ]
        }
        for c in CASES
    ]


@app.post("/api/verify", response_model=VerifyResponse)
def verify_patch(req: VerifyRequest):
    try:
        return verify(req.case_id, req.candidate_id, req.mode)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
