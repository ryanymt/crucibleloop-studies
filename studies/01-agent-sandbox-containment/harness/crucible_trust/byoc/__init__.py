"""BYOC (H3) scaffolding: a non-root Dockerfile + declarative isolation checks.

See README.md for the AR-Reader-grant + service-agent open question (B-1) and the
build/push steps that are DELIBERATELY not performed by this harness.
"""

from .probe import Check, describe_checks, local_introspection  # noqa: F401
