"""S12 part 2, wave 1 (unit N7): `context_for` and `LazyScanExtension` of `supplychain.bridge`.

The root callback stores `context_for(ctx.obj)` in `ctx.obj`; `scan skill` and `scan plugin` read it
back with `extension_from`. What is pinned: the context is a NEW dict that keeps what the caller
had (a Mapping; anything else is dropped), never changes its input and keeps an extension that was
injected under the key; the stored value is a lazy extension that builds the real one once, on
first use, and hands every argument through; a factory that cannot be imported is
`extension_unavailable` (exit 2), a factory that fails otherwise propagates, and a missing
`cli_scan_ext` gives the same answer through the default factory.
"""

import inspect
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from types import MappingProxyType
from typing import Final, cast

import pytest

from yakiire.security.extension import (
    EXTENSION_KEY,
    ExtensionUnavailable,
    Finished,
    Kind,
    Prepared,
    ScanExtension,
    ScanExtras,
    extension_from,
)
from yakiire.security.models import ScanResult
from yakiire.supplychain.bridge import LazyScanExtension, context_for, default_factory
from yakiire.supplychain.cli_scan_ext import SupplychainScanExtension

RULESET: Final = "probe-ruleset"
EXTENSION_MODULE: Final = "yakiire.supplychain.cli_scan_ext"
NOT_MAPPINGS: Final[tuple[object, ...]] = ("scan", 3, ["a"], ("a", 1), object(), True)


class Recorder:
    """A real object that conforms to the seam and writes down every call it gets."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[object, ...], dict[str, object]]] = []

    def prepare(self, extras: ScanExtras, *, ruleset_version: str) -> Prepared:
        self.calls.append(("prepare", (extras,), {"ruleset_version": ruleset_version}))
        return Prepared(extras.tier, None, None, None, ("note: recorded",), 0, extras.home)

    def finish(
        self,
        extras: ScanExtras,
        prepared: Prepared,
        results: Sequence[ScanResult],
        *,
        folders: Sequence[Path],
        rendered: str,
        exit_code: int,
        target_kind: Kind,
    ) -> Finished:
        keywords: dict[str, object] = {
            "folders": folders,
            "rendered": rendered,
            "exit_code": exit_code,
            "target_kind": target_kind,
        }
        self.calls.append(("finish", (extras, prepared, results), keywords))
        return Finished(("note: finished",), exit_code)


class CountingFactory:
    """A factory that counts its calls and hands out one fixed extension."""

    def __init__(self, built: object) -> None:
        self.built = built
        self.calls = 0

    def __call__(self) -> ScanExtension:
        self.calls += 1
        return cast("ScanExtension", self.built)


def _raiser(error: BaseException) -> Callable[[], ScanExtension]:
    def factory() -> ScanExtension:
        raise error

    return factory


def _prepare(extension: ScanExtension) -> Prepared:
    return extension.prepare(ScanExtras(), ruleset_version=RULESET)


def _finish(extension: ScanExtension, prepared: Prepared) -> Finished:
    return extension.finish(
        ScanExtras(),
        prepared,
        (),
        folders=(),
        rendered="",
        exit_code=0,
        target_kind="skill",
    )


# --- context_for ------------------------------------------------------------------------------


def test_a_context_for_nothing_holds_only_the_lazy_extension() -> None:
    context = context_for(None)
    assert type(context) is dict
    assert list(context) == [EXTENSION_KEY]
    assert isinstance(context[EXTENSION_KEY], LazyScanExtension)


def test_a_context_for_a_mapping_is_a_new_dict_with_both_keys_and_the_input_is_unchanged() -> None:
    existing: dict[str, object] = {"a": 1}
    context = context_for(existing)
    assert context is not existing
    assert context["a"] == 1
    assert isinstance(context[EXTENSION_KEY], LazyScanExtension)
    assert existing == {"a": 1}


def test_the_values_of_the_input_are_kept_as_they_are() -> None:
    shared = ["kept"]
    context = context_for({"list": shared})
    assert context["list"] is shared


def test_a_read_only_mapping_is_accepted_and_the_answer_is_a_plain_dict() -> None:
    context = context_for(MappingProxyType({"a": 1}))
    assert type(context) is dict
    assert context["a"] == 1
    assert EXTENSION_KEY in context


@pytest.mark.parametrize("existing", NOT_MAPPINGS, ids=lambda value: type(value).__name__)
def test_a_value_that_is_not_a_mapping_is_dropped(existing: object) -> None:
    context = context_for(existing)
    assert list(context) == [EXTENSION_KEY]


def test_an_extension_that_was_injected_under_the_key_is_kept() -> None:
    fake = Recorder()
    existing: dict[str, object] = {EXTENSION_KEY: fake, "a": 1}
    context = context_for(existing)
    assert context[EXTENSION_KEY] is fake
    assert context["a"] == 1
    assert context is not existing
    assert existing[EXTENSION_KEY] is fake


def test_an_injected_extension_wins_and_the_factory_is_never_asked() -> None:
    fake = Recorder()
    factory = CountingFactory(Recorder())
    context = context_for({EXTENSION_KEY: fake}, factory=factory)
    extension_from(context).prepare(ScanExtras(), ruleset_version=RULESET)
    assert factory.calls == 0
    assert [name for name, _, _ in fake.calls] == ["prepare"]


def test_a_context_built_from_a_context_keeps_its_lazy_extension_and_a_fresh_one_has_its_own() -> (
    None
):
    first = context_for(None)
    second = context_for(first)
    assert second[EXTENSION_KEY] is first[EXTENSION_KEY]
    assert context_for(None)[EXTENSION_KEY] is not first[EXTENSION_KEY]


def test_the_seam_finds_the_lazy_extension_in_the_context() -> None:
    context = context_for(None)
    extension = extension_from(context)
    assert isinstance(extension, LazyScanExtension)
    assert extension is context[EXTENSION_KEY]


def test_the_seam_still_refuses_a_missing_context() -> None:
    with pytest.raises(ExtensionUnavailable) as caught:
        extension_from(None)
    assert caught.value.exit_code == 2
    assert caught.value.reason == "extension_unavailable"


def test_the_default_factory_of_the_context_is_the_default_factory_of_the_module() -> None:
    parameter = inspect.signature(context_for).parameters["factory"]
    assert parameter.default is default_factory
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY


# --- the lazy extension -----------------------------------------------------------------------


def test_nothing_is_built_until_the_first_call() -> None:
    factory = CountingFactory(Recorder())
    context_for(None, factory=factory)
    LazyScanExtension(factory)
    extension_from(context_for(None, factory=factory))
    assert factory.calls == 0


def test_the_factory_runs_exactly_once_across_prepare_and_finish() -> None:
    built = Recorder()
    factory = CountingFactory(built)
    extension = extension_from(context_for(None, factory=factory))
    prepared = _prepare(extension)
    _prepare(extension)
    _finish(extension, prepared)
    _finish(extension, prepared)
    assert factory.calls == 1
    assert [name for name, _, _ in built.calls] == ["prepare", "prepare", "finish", "finish"]


def test_finish_as_the_first_call_builds_the_extension_once_too() -> None:
    built = Recorder()
    factory = CountingFactory(built)
    extension = LazyScanExtension(factory)
    prepared = Prepared(None, None, None, None, (), 0)
    _finish(extension, prepared)
    _prepare(extension)
    assert factory.calls == 1


def test_prepare_hands_every_argument_through_and_returns_the_answer_as_it_is() -> None:
    built = Recorder()
    extension = LazyScanExtension(CountingFactory(built))
    extras = ScanExtras(tier="domain", home=Path("/probe-home"))
    prepared = extension.prepare(extras, ruleset_version=RULESET)
    assert prepared.tier == "domain"
    assert prepared.home == Path("/probe-home")
    assert prepared.notes == ("note: recorded",)
    assert built.calls == [("prepare", (extras,), {"ruleset_version": RULESET})]


def test_finish_hands_every_argument_through_and_returns_the_answer_as_it_is() -> None:
    built = Recorder()
    extension = LazyScanExtension(CountingFactory(built))
    extras = ScanExtras(record=True)
    prepared = Prepared(None, None, None, None, (), 0)
    folders = (Path("/probe/a"), Path("/probe/b"))
    results: tuple[ScanResult, ...] = ()
    finished = extension.finish(
        extras,
        prepared,
        results,
        folders=folders,
        rendered="report text\n",
        exit_code=3,
        target_kind="plugin",
    )
    assert finished == Finished(("note: finished",), 3)
    assert built.calls == [
        (
            "finish",
            (extras, prepared, results),
            {
                "folders": folders,
                "rendered": "report text\n",
                "exit_code": 3,
                "target_kind": "plugin",
            },
        )
    ]


def test_an_import_error_of_the_factory_is_extension_unavailable_in_prepare_and_in_finish() -> None:
    cause = ImportError("no such module")
    extension = LazyScanExtension(_raiser(cause))
    with pytest.raises(ExtensionUnavailable) as from_prepare:
        _prepare(extension)
    with pytest.raises(ExtensionUnavailable) as from_finish:
        _finish(extension, Prepared(None, None, None, None, (), 0))
    for caught in (from_prepare, from_finish):
        assert caught.value.exit_code == 2
        assert caught.value.reason == "extension_unavailable"
        assert caught.value.__cause__ is cause


def test_a_module_not_found_error_of_the_factory_is_extension_unavailable() -> None:
    extension = LazyScanExtension(_raiser(ModuleNotFoundError("no module")))
    with pytest.raises(ExtensionUnavailable):
        _prepare(extension)


def test_another_error_of_the_factory_propagates_as_it_is() -> None:
    boom = ValueError("the factory is broken")
    extension = LazyScanExtension(_raiser(boom))
    with pytest.raises(ValueError, match="the factory is broken") as caught:
        _prepare(extension)
    assert caught.value is boom
    assert not isinstance(caught.value, ExtensionUnavailable)


def test_an_error_of_the_real_extension_is_not_turned_into_unavailable() -> None:
    class Failing(Recorder):
        def prepare(self, extras: ScanExtras, *, ruleset_version: str) -> Prepared:
            raise ImportError("raised by the extension, after it was built")

    extension = LazyScanExtension(CountingFactory(Failing()))
    with pytest.raises(ImportError, match="after it was built") as caught:
        _prepare(extension)
    assert not isinstance(caught.value, ExtensionUnavailable)


@pytest.mark.parametrize("answer", [None, object(), "text"], ids=["none", "object", "text"])
def test_a_factory_that_returns_no_extension_is_unavailable_and_nothing_is_cached(
    answer: object,
) -> None:
    factory = CountingFactory(answer)
    extension = LazyScanExtension(factory)
    with pytest.raises(ExtensionUnavailable):
        _prepare(extension)
    with pytest.raises(ExtensionUnavailable):
        _prepare(extension)
    assert factory.calls == 2


# --- the default factory ----------------------------------------------------------------------


def test_the_default_factory_builds_the_supplychain_extension() -> None:
    built = default_factory()
    assert isinstance(built, SupplychainScanExtension)
    assert extension_from({EXTENSION_KEY: built}) is built


def test_the_default_factory_is_used_when_no_factory_is_given() -> None:
    held = context_for(None)[EXTENSION_KEY]
    assert isinstance(held, LazyScanExtension)
    prepared = _prepare(held)
    assert prepared.exit_floor == 0
    assert prepared.notes == ()
    assert prepared.baseline is None


def test_a_missing_extension_module_is_extension_unavailable_through_the_default_factory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, EXTENSION_MODULE, None)
    extension = extension_from(context_for(None))
    with pytest.raises(ExtensionUnavailable) as caught:
        _prepare(extension)
    assert caught.value.exit_code == 2
    assert isinstance(caught.value.__cause__, ImportError)


def test_every_name_of_the_module_is_listed_and_nothing_else() -> None:
    import yakiire.supplychain.bridge as bridge

    assert sorted(bridge.__all__) == ["LazyScanExtension", "context_for", "default_factory"]
    for name in bridge.__all__:
        assert callable(getattr(bridge, name))
