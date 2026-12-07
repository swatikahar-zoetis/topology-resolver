# Topology Resolver

FastAPI service that enriches a T01 incident case envelope with resource and CMDB details.

## Setup

Install dependencies from `requirements.txt`. Configure the CMDB API with environment
variables `CLIENT_ID`, `CLIENT_SECRET`, `SNOW_ENDPOINT`, and either `SNOW_API_URL` or
`SNOW_URL`. Optional connection settings include `SNOW_TOKEN_URL`, `SNOW_SCOPE`,
`SNOW_CA_BUNDLE`, `SNOW_VERIFY_SSL`, and `SNOW_TIMEOUT`.

Keep credentials in a local `.env` file or environment variables; `.env` files are ignored
by Git. Operational exports, tool-runner inputs/outputs, and environment-specific settings
are intentionally not included.

## Run

From the repository root:

```powershell
uvicorn main:app --app-dir CODE_EXECUTION --host 0.0.0.0 --port 5000
```

The service accepts a T01 case envelope at `POST /` and provides a health check at
`GET /health`.

## Tests

```powershell
python -m unittest discover -s CODE_EXECUTION/tests
```
