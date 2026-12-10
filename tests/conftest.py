import asyncio

import pytest
from fastapi.responses import JSONResponse
from httpx import ASGITransport, AsyncClient

from app.main import create_app


@pytest.fixture
def dispatched():
    return []


@pytest.fixture
def client(dispatched):
    async def processor(event):
        dispatched.append(event)
        await asyncio.sleep(0)
        return JSONResponse({"processed": event["type"]})

    return AsyncClient(
        transport=ASGITransport(app=create_app(processor)), base_url="http://test"
    )
