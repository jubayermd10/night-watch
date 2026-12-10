import asyncio

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from .sequencing import EventProcessor, SessionProcessor
from .validation import ValidationError, parse_event

DECIDE_TIMEOUT_SECONDS = 8


def create_app(processor: EventProcessor | None = None) -> FastAPI:
    application = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @application.get("/")
    async def index() -> dict[str, object]:
        return {
            "service": "night-watch",
            "endpoints": ["/health", "/decide"],
        }

    @application.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @application.post("/decide", response_model=None)
    async def decide(request: Request) -> Response:
        deadline = asyncio.timeout(DECIDE_TIMEOUT_SECONDS)
        try:
            async with deadline:
                body = await request.body()
                try:
                    event = parse_event(body)
                except ValidationError as error:
                    return JSONResponse({"error": error.code}, status_code=400)
                if processor is None:
                    return Response(status_code=501)
                return await processor(event)
        except TimeoutError:
            if not deadline.expired():
                raise
            return Response(status_code=504)

    return application


app = create_app(SessionProcessor())
