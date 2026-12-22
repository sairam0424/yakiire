"""How a command answers the questions the security gate puts (R-6): one helper, three commands.

`gate_choice(yes=, no_scan=, prompt=)` is the one place that turns the flags `--yes` and
`--no-scan` into the two answerers the gate takes. `install`, `plugin add` and `skill add` all
call it, so the three commands cannot differ.

* `--yes` fills ONLY the ordinary asker: it answers yes to an ordinary question. It is never
  handed to the override.
* `--no-scan` sets `no_scan` (the caller puts it into `PlanOptions` and builds the gate with it)
  and fills `override`: an asker that is answered by a prompt and by nothing else. With no prompt
  (a run that cannot ask) it declines, so an ask that only an override can answer ends in
  E_SECURITY_GATE, exit status 3. `--yes` together with `--no-scan` changes nothing about the
  override.
* The gate ALWAYS runs. `--no-scan` never skips it: the gate decides every candidate, and for the
  one tier that may be loosened it answers with an ask that only the override can approve.

The two answerers are also the two fields `InstallDeps.asker` and `InstallDeps.override`: the
engine builder (`cli_deps.engine_for`) copies them into the `InstallDeps` and nothing else reads
`GateChoice`, so a second copy of the answers cannot drift (`cli_deps.engine_of` checks it).

Question texts say what the answer does and never call a prompt a boundary (S12G-1). Engine types
are imported for type checking only (IC-13): this module loads no gate.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from yakiire.install.cli_out import scrubbed

if TYPE_CHECKING:
    from yakiire.install.gate import Asker, CandidateLike, GateOutcome

type Prompt = Callable[[str], bool]
type Question = Callable[[CandidateLike, GateOutcome], str]


@dataclass(frozen=True, slots=True)
class GateChoice:
    """What the flags decided: `no_scan` for the plan and the gate, and the two answerers."""

    no_scan: bool
    asker: Asker | None
    override: Asker | None


def _always_yes(candidate: CandidateLike, outcome: GateOutcome) -> bool:
    """The `--yes` answer: yes to an ordinary question."""
    return True


def _declining(candidate: CandidateLike, outcome: GateOutcome) -> bool:
    """The override of a run with no prompt: there is nobody to give the approval."""
    return False


def _ordinary_question(candidate: CandidateLike, outcome: GateOutcome) -> str:
    return scrubbed(f"Install {candidate.kind} {candidate.name}? ({outcome.reason})")


def _override_question(candidate: CandidateLike, outcome: GateOutcome) -> str:
    return scrubbed(
        f"Install {candidate.kind} {candidate.name} without the security scan? "
        "Only this answer can approve it; --yes does not."
    )


def _prompting(prompt: Prompt, question: Question) -> Asker:
    def ask(candidate: CandidateLike, outcome: GateOutcome) -> bool:
        return prompt(question(candidate, outcome)) is True

    return ask


def gate_choice(*, yes: bool, no_scan: bool, prompt: Prompt | None) -> GateChoice:
    """The answerers for the flags given; `prompt` is None when the run cannot ask."""
    if yes:
        asker: Asker | None = _always_yes
    else:
        asker = None if prompt is None else _prompting(prompt, _ordinary_question)
    if not no_scan:
        return GateChoice(False, asker, None)
    override: Asker = _declining if prompt is None else _prompting(prompt, _override_question)
    return GateChoice(True, asker, override)
