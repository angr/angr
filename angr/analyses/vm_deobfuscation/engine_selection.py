from __future__ import annotations

import threading
from contextlib import contextmanager
from weakref import WeakKeyDictionary

from angr.engines import UberEngine
from angr.engines.vm_deobfuscation import PushanUberEngine, VMHeavyMixin, VMPointerTrackingMixin, VMStateStorageMixin

_VM_MIXINS = (VMHeavyMixin, VMStateStorageMixin, VMPointerTrackingMixin)

# project -> the default engine class of the project that `vm_default_engine` replaced
_USER_ENGINES: WeakKeyDictionary = WeakKeyDictionary()


def vm_engine_class(engine_cls: type) -> type:
    """
    Get the engine class that VM deobfuscation runs on for a project with the default engine class `engine_cls`.
    """
    if engine_cls is UberEngine:
        return PushanUberEngine
    if all(issubclass(engine_cls, mixin) for mixin in _VM_MIXINS):
        return engine_cls
    mixins = ", ".join(mixin.__name__ for mixin in _VM_MIXINS)
    raise TypeError(
        f"VM deobfuscation cannot run on the default engine {engine_cls.__module__}.{engine_cls.__qualname__}. "
        f"Create the project with engine=angr.engines.vm_deobfuscation.PushanUberEngine, or add the mixins "
        f"{mixins} from angr.engines.vm_deobfuscation as the last base classes of the engine."
    )


def user_default_engine(project) -> type:
    """
    Get the default engine class that the user gave the project.
    """
    return _USER_ENGINES.get(project, project.factory.default_engine_factory)


@contextmanager
def vm_default_engine(project):
    """
    Make the default engine of the project an engine with the VM deobfuscation mixins inside the `with` block.
    """
    factory = project.factory
    user_cls = factory.default_engine_factory
    vm_cls = vm_engine_class(user_cls)
    if vm_cls is user_cls:
        yield
        return

    # the factory caches one engine instance per thread
    user_tls = factory._tls
    factory.default_engine_factory = vm_cls
    factory._tls = threading.local()
    _USER_ENGINES[project] = user_cls
    try:
        yield
    finally:
        factory.default_engine_factory = user_cls
        factory._tls = user_tls
        del _USER_ENGINES[project]
