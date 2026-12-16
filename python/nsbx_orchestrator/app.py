"""Starlette application: the agent-facing HTTP API (design §12.1)."""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

from nsbx_policy import Policy, PolicyDenied
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from .auth import Principal, TokenAuth
from .jobs import Busy, Conflict, JobManager, JobRecord
from .schemas import JobRequest

MAX_BODY_BYTES = 128 * 1024

Handler = Callable[[Request, Principal], Awaitable[Response]]


def _problem(status: int, code: str, message: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message, **extra}}, status_code=status)


def create_app(jobs: JobManager, auth: TokenAuth, policy: Policy) -> Starlette:
    def authed(handler: Handler) -> Callable[[Request], Awaitable[Response]]:
        async def wrapper(request: Request) -> Response:
            principal = auth.authenticate(request.headers.get("authorization"))
            if principal is None:
                return _problem(401, "unauthenticated", "missing or invalid bearer token")
            return await handler(request, principal)

        return wrapper

    def job_id_of(request: Request) -> uuid.UUID | None:
        try:
            return uuid.UUID(request.path_params["job_id"])
        except ValueError:
            return None

    async def admit(request: Request, principal: Principal) -> JobRecord | Response:
        """Validate, narrow and admit a job; a Response means it was refused."""
        body = await request.body()
        if len(body) > MAX_BODY_BYTES:
            return _problem(413, "request_too_large", f"body exceeds {MAX_BODY_BYTES} bytes")
        try:
            req = JobRequest.model_validate_json(body)
        except ValidationError as e:
            details = [{"field": ".".join(str(x) for x in err["loc"]), "message": err["msg"]} for err in e.errors()]
            return _problem(400, "invalid_request", "request failed validation", details=details)
        if req.profile not in principal.profiles:
            return _problem(
                403,
                "profile_not_allowed",
                f"profile {req.profile!r} is not allowed for this principal",
                field="profile",
                allowed=sorted(principal.profiles),
                hint="use GET /v1/profiles",
            )
        # Same narrow() as the supervisor (crates/nsbx-policy via PyO3). The
        # supervisor re-checks; this gives the agent the denial immediately.
        try:
            policy.narrow(principal.policy_json(), json.dumps(req.policy_request()))
        except PolicyDenied as e:
            denial = json.loads(e.args[0])
            message = f"{denial['field']}: {denial['hint']}"
            return JSONResponse({"error": {"category": "policy", "message": message, **denial}}, status_code=422)
        # A disconnected supervisor is always retryable 503, before any
        # feature-gating decision, so a temporarily disconnected supervisor
        # never turns a microVM submit into a non-retryable 422 (design §2.7).
        if not jobs.connected:
            return _problem(503, "supervisor_unavailable", "the sandbox supervisor is not connected", retryable=True)
        # A microVM profile is only "implemented" when the supervisor reported
        # the backend on; otherwise submission is refused here (design §2.7).
        env = json.loads(policy.environment(req.profile))
        if env.get("implemented", {}).get("microvm"):
            microvm_on = bool(jobs.features.get("microvm"))
            if not microvm_on:
                return _problem(
                    422,
                    "unsupported_feature",
                    "the microvm backend is not enabled on this supervisor",
                    field="backend",
                    requested="microvm",
                )
        try:
            return await jobs.submit(principal.id, req)
        except Busy:
            return JSONResponse(
                {"error": {"code": "busy", "message": "admission queue is full", "retryable": True}},
                status_code=429,
                headers={"Retry-After": "2"},
            )
        except Conflict:
            return _problem(409, "idempotency_conflict", "job_id already used with a different request")

    def sse(rec: JobRecord) -> StreamingResponse:
        async def stream() -> AsyncIterator[bytes]:
            yield f"event: job\ndata: {json.dumps({'job_id': str(rec.job_id)})}\n\n".encode()
            async for ev in jobs.events(rec):
                yield f"event: {ev.kind}\ndata: {json.dumps(ev.data)}\n\n".encode()

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})

    async def submit(request: Request, principal: Principal) -> Response:
        rec = await admit(request, principal)
        if isinstance(rec, Response):
            return rec
        return JSONResponse(rec.view().model_dump(mode="json"), status_code=202)

    async def run(request: Request, principal: Principal) -> Response:
        """Submit and stream in one call."""
        rec = await admit(request, principal)
        return rec if isinstance(rec, Response) else sse(rec)

    async def get_job(request: Request, principal: Principal) -> Response:
        jid = job_id_of(request)
        rec = jobs.get(principal.id, jid) if jid else None
        if rec is None:
            return _problem(404, "not_found", "no such job")
        return JSONResponse(rec.view().model_dump(mode="json"))

    async def cancel(request: Request, principal: Principal) -> Response:
        jid = job_id_of(request)
        rec = await jobs.cancel(principal.id, jid) if jid else None
        if rec is None:
            return _problem(404, "not_found", "no such job")
        return JSONResponse(rec.view().model_dump(mode="json"), status_code=202)

    async def events(request: Request, principal: Principal) -> Response:
        jid = job_id_of(request)
        rec = jobs.get(principal.id, jid) if jid else None
        if rec is None:
            return _problem(404, "not_found", "no such job")
        return sse(rec)

    def visible_profiles(principal: Principal) -> set[str]:
        return set(principal.profiles) & set(jobs.profiles) & set(policy.profile_names())

    async def profiles(request: Request, principal: Principal) -> Response:
        return JSONResponse({"profiles": sorted(visible_profiles(principal))})

    async def environment(request: Request, principal: Principal) -> Response:
        name = request.path_params["name"]
        if name not in visible_profiles(principal):
            return _problem(404, "not_found", "no such profile for this principal")
        env = json.loads(policy.environment(name))
        # `implemented.microvm` is true only when the profile is a microVM
        # profile AND the supervisor reported `microvm: true` (design §2.7).
        microvm_ready = bool(jobs.features.get("microvm")) if jobs.connected else False
        if env.get("implemented", {}).get("microvm"):
            env["implemented"]["microvm"] = microvm_ready
        return JSONResponse(env)

    async def health(request: Request) -> Response:
        status = 200 if jobs.connected else 503
        microvm = bool(jobs.features.get("microvm")) if jobs.connected else False
        return JSONResponse(
            {
                "supervisor_connected": jobs.connected,
                "features": {
                    "namespace": True,
                    "egress_proxy": False,
                    "microvm": microvm,
                },
            },
            status_code=status,
        )

    return Starlette(
        routes=[
            Route("/v1/jobs", authed(submit), methods=["POST"]),
            Route("/v1/run", authed(run), methods=["POST"]),
            Route("/v1/jobs/{job_id}", authed(get_job), methods=["GET"]),
            Route("/v1/jobs/{job_id}/cancel", authed(cancel), methods=["POST"]),
            Route("/v1/jobs/{job_id}/events", authed(events), methods=["GET"]),
            Route("/v1/profiles", authed(profiles), methods=["GET"]),
            Route("/v1/profiles/{name}/environment", authed(environment), methods=["GET"]),
            Route("/v1/health", health, methods=["GET"]),
        ]
    )
