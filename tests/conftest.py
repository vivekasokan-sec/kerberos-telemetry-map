"""Shared paths for the labelled samples and audit exports."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load_builder() -> ModuleType:
    path = ROOT / "samples" / "build_cases.py"
    spec = importlib.util.spec_from_file_location("build_cases", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def sample_document() -> dict[str, object]:
    document = load_builder().build_document()
    if not isinstance(document, dict):
        raise TypeError("builder did not return an object")
    return document
