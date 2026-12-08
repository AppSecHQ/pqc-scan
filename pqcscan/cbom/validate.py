"""Validation against the CycloneDX 1.6 JSON schema (vendored under data/schema)."""

from __future__ import annotations

import json
from functools import lru_cache

from jsonschema import Draft7Validator
from referencing import Registry, Resource

from ..config import data_path

BOM_SCHEMA_ID = "http://cyclonedx.org/schema/bom-1.6.schema.json"
_SCHEMA_FILES = ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")


@lru_cache(maxsize=1)
def _registry() -> Registry:
    resources = []
    for name in _SCHEMA_FILES:
        schema = json.loads(data_path(f"schema/{name}").read_text())
        resources.append((schema["$id"], Resource.from_contents(schema)))
    return Registry().with_resources(resources)


@lru_cache(maxsize=4)
def _validator(pointer: str) -> Draft7Validator:
    return Draft7Validator({"$ref": BOM_SCHEMA_ID + pointer}, registry=_registry())


def bom_errors(bom: dict, limit: int = 10) -> list[str]:
    """Schema violations of a whole BOM document, as short messages. Empty when valid."""
    errors = []
    for error in _validator("").iter_errors(bom):
        location = "/".join(str(p) for p in error.absolute_path) or "(root)"
        errors.append(f"{location}: {error.message[:200]}")
        if len(errors) >= limit:
            break
    return errors


def component_valid(component: dict) -> bool:
    return _validator("#/definitions/component").is_valid(component)
