"""Route modules of the API. main.py includes the `router` of every module in this package under /v1 with
the bearer-token dependency, so a route task never edits main.py. Each module defines its own pydantic
models (shared ones live in msm_api.models)."""
