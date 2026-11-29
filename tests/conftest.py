"""Shared test fixtures."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

SAMPLES_DIR = Path(__file__).parent.parent / "samples"


@pytest.fixture
def samples_dir() -> Path:
    return SAMPLES_DIR


@pytest.fixture
def sample_spf_fail() -> Path:
    return SAMPLES_DIR / "sample_01_spf_fail.eml"


@pytest.fixture
def sample_spoofed_display() -> Path:
    return SAMPLES_DIR / "sample_02_spoofed_display.eml"


@pytest.fixture
def sample_safe_links() -> Path:
    return SAMPLES_DIR / "sample_03_safe_links.eml"


@pytest.fixture
def sample_macro() -> Path:
    return SAMPLES_DIR / "sample_04_macro_attachment.eml"


@pytest.fixture
def sample_smuggling() -> Path:
    return SAMPLES_DIR / "sample_05_html_smuggling.eml"
