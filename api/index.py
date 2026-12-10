"""Vercel serverless entrypoint for the Night Watch API."""

from app.main import app

__all__ = ["app"]
