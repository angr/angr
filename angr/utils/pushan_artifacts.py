"""
The location of the diagnostic artifacts of PUSHAN.

Every SVG, pickle and counter that the VM deobfuscation pipeline writes goes through :class:`ArtifactStore`, so
the caller decides the location once.

The location is the explicit `artifacts_dir` argument, then `$PUSHAN_ARTIFACTS_DIR`, then the current working
directory.

`last_decomp_result.c` does not go through :class:`ArtifactStore`, because the evaluation harness copies
`last_decomp_result.c` out of the CWD of each target.
"""

from __future__ import annotations

import os
from pathlib import Path

ENV_VAR = "PUSHAN_ARTIFACTS_DIR"

_PROJECT_ATTR = "_pushan_artifact_store"


def resolve_artifacts_dir(artifacts_dir: str | os.PathLike | None = None) -> Path:
    """
    The explicit argument wins, then `$PUSHAN_ARTIFACTS_DIR`, then the CWD.
    """
    if artifacts_dir is None:
        artifacts_dir = os.environ.get(ENV_VAR) or None
    if artifacts_dir is None:
        return Path.cwd().resolve()
    return Path(artifacts_dir).expanduser().resolve()


class ArtifactStore:
    """
    A directory that the pipeline writes diagnostics into.
    `name` may contain "/" to use a subdirectory. We create parent directories on demand.
    """

    __slots__ = ("dir",)

    def __init__(self, artifacts_dir: str | os.PathLike | None = None):
        self.dir = resolve_artifacts_dir(artifacts_dir)
        self.dir.mkdir(parents=True, exist_ok=True)

    def path(self, name: str | os.PathLike) -> Path:
        p = self.dir / name
        if p.parent != self.dir:
            p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def open(self, name: str | os.PathLike, mode: str = "w", **kwargs):
        return self.path(name).open(mode, **kwargs)

    def __repr__(self):
        return f"<ArtifactStore {self.dir}>"


def store_for(project, artifacts_dir: str | os.PathLike | None = None) -> ArtifactStore:
    """
    Return the store of `project`, which we create on first use.
    An explicit `artifacts_dir` points the project at that directory.
    """
    store = getattr(project, _PROJECT_ATTR, None)
    if store is None or artifacts_dir is not None:
        store = ArtifactStore(artifacts_dir)
        setattr(project, _PROJECT_ATTR, store)
    return store
