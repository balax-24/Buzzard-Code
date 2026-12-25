"""Bounded retries for cloud provider HTTP requests."""

from __future__ import annotations

import logging
import re
import time
from typing import Any, Dict, Optional

import httpx

logger = logging.getLogger(__name__)

RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})
MAX_RETRIES = 5
MAX_RETRY_DELAY = 65.0


def _requested_delay(response: httpx.Response) -> Optional[float]:
    header = response.headers.get("retry-after", "")
    if header.replace(".", "", 1).isdigit():
        return float(header)
    match = re.search(r'"retryDelay":\s*"(\d+(?:\.\d+)?)s"', response.text)
    return float(match.group(1)) + 1.0 if match else None


def can_retry(response: httpx.Response) -> bool:
    """False when the server asks for a longer wait than we allow, such as a used-up daily quota."""
    delay = _requested_delay(response)
    return response.status_code in RETRYABLE_STATUS and (delay is None or delay <= MAX_RETRY_DELAY)


def retry_delay(response: httpx.Response, attempt: int) -> float:
    """Uses the delay the server asks for, capped, otherwise exponential backoff."""
    requested = _requested_delay(response)
    return float(2 ** attempt) if requested is None else min(requested, MAX_RETRY_DELAY)


def post_with_retries(client: httpx.Client, url: str, headers: Dict[str, str], payload: Dict[str, Any]) -> httpx.Response:
    """POSTs, retrying rate limits, server errors and timeouts. Returns the final response."""
    for attempt in range(MAX_RETRIES + 1):
        try:
            response = client.post(url, headers=headers, json=payload)
        except httpx.TimeoutException:
            if attempt == MAX_RETRIES:
                raise
            logger.info("The model API timed out; retry %d of %d", attempt + 1, MAX_RETRIES)
            time.sleep(float(2 ** attempt))
            continue
        if can_retry(response) and attempt < MAX_RETRIES:
            delay = retry_delay(response, attempt)
            logger.info("The model API answered %d; waiting %.0f s before retry %d of %d",
                        response.status_code, delay, attempt + 1, MAX_RETRIES)
            time.sleep(delay)
            continue
        return response
    raise RuntimeError("Retry loop ended without a response.")
