from agentic_utils.middleware import AuthMiddleware
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from settings import get_settings
from dotenv import load_dotenv
from constants import HEALTHY_STATUS, UNHEALTHY_STATUS
from data_source import resolve_case

load_dotenv()
_settings = get_settings()

app = FastAPI()

origins = ['*']
app.add_middleware(
    CORSMiddleware,
    allow_origins=_settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.add_middleware(AuthMiddleware)


@app.post("/")
async def tool(request: Request):
    # Fills the contract v2.0 `resource` section (section 3.2) on the case envelope produced by
    # the T01 tool, and returns the same envelope with `status` and `trace` advanced to step 2.
    #
    # Request body: the JSON emitted by `itops_diag_incident_context_from_tool`
    # (i.e. incident_T01_<INC>.json).
    try:
        payload = await request.json()
    except Exception:
        payload = None

    if not payload:
        raise HTTPException(status_code=400, detail="Request body must be the T01 case envelope JSON.")

    try:
        return resolve_case(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/health")
async def health_check():
    try:
        return HEALTHY_STATUS
    except Exception:
        return UNHEALTHY_STATUS


# Don't change these lines
# ======================
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, port=_settings.port, host=_settings.host)
