"""Chat panel widget mounted as a sidebar on the active screen.

Wave-3 additions (T5/T6/T8/T10):

- Servonaut-AI streaming routing via :meth:`_do_send_servonaut`. Routes
  user prompts through ``app.servonaut_provider.stream_chat`` when the
  active provider (per :class:`ProviderPreferenceResolver`) is
  ``"servonaut"``; falls back to the existing chat-service path for
  user-keyed providers (OpenAI / Anthropic / Ollama / Gemini).

- Quota footer + provider header indicator. The footer reads from
  ``app.auth_service`` cached :class:`AIQuota`; the header indicator
  shows S/O/A/G/L for the active provider.

- T5 error matrix routing through
  :func:`ai_error_handler.map_error_to_action`: each error code drives
  a deterministic toast / modal / banner UX action.

- T6 tool-bridge driver: stream events of type ``tool_call`` are dispatched
  through ``app.ai_tool_bridge``, with confirm modals (single-y/n
  for ``standard``; typed-RUN for ``dangerous``) sized by guard level.

- T8 top-up flow: ``MODAL_QUOTA_EXHAUSTED`` and
  ``MODAL_BUDGET_EXHAUSTED`` actions push :class:`AITopUpModal`; on a
  pack pick we call ``ServonautProvider.topup_checkout``, open the URL
  via :func:`webbrowser.open`, then schedule
  ``auth.schedule_post_topup_refresh()``.

- T10 second-upstream-unavailable watcher tracks the timestamps of
  ``upstream_unavailable`` errors; on the second hit within 60s we
  either auto-fall-back (when ``ai.local_fallback_provider`` is set)
  or push :class:`AIFallbackPromptModal`.

The Wave-2 ``_do_send`` path remains as the entry point — it dispatches
to ``_do_send_servonaut`` only when the resolver picks Servonaut.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import threading
import time
import webbrowser
from copy import deepcopy
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple, Union

from textual.css.query import NoMatches
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, Horizontal, VerticalScroll
from textual.content import Content
from textual.markup import MarkupError
from textual.widget import Widget
from textual.widgets import Button, Input, Label, Static, TextArea

from servonaut.i18n import tr, trc, trn
from servonaut.services.memory.provider import instance_provider
from servonaut.services.plan_labels import PRICING_URL
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.widgets.link_button import LinkButton
from servonaut.utils.demo_display import connection_instance, display_text
from servonaut.utils.instance_resolver import AmbiguousInstanceError
from servonaut.utils.markup import escape_markup, literal
from servonaut.widgets.chat_tool_result import (
    result_content, result_header, shown_lines, tool_result_widget,
)

# D6 — module-level ``logger`` placed AFTER all imports so static analysers
# can verify import ordering and lint rules don't flag the gap.
logger = logging.getLogger(__name__)

#: Tool calls whose name a later result row can look up (the newest ones).
_MAX_REMEMBERED_TOOL_NAMES = 256


# Minimal AI Logo (Matches Website)
SERVONAUT_LOGO = (
    f"[bold $text-accent]🖧[/]  [bold]{tr('Servonaut AI Assistant')}[/]\n"
    f"   [bold $text-success]●[/] {tr('MCP server online')}"
)

# Inline bot marker for assistant messages
BOT_MARKER = "[bold $text-accent]\u25c9[/]"
_BOT_MARKER_CONTENT = Content.styled("\u25c9", "bold $text-accent")

# T10 watcher: the second ``upstream_unavailable`` within this window
# triggers either an auto-fallback (when ``ai.local_fallback_provider``
# is set) or the :class:`AIFallbackPromptModal`. Per architect plan
# \u00a7T10 invariants.
_UPSTREAM_FAILURE_WINDOW_S = 60.0

# A team-memory lookup that answers within this many seconds leaves the
# thinking indicator alone (a user without a team never sees it change).
_TEAM_STATUS_DELAY_SECONDS = 0.3

# What the thinking indicator says until a turn has something better to show.
_DEFAULT_THINKING_TEXT = tr("Servonaut is thinking...")

# Single-character provider indicator (Risk register \u00a79). Mirrors
# Servonaut/OpenAI/Anthropic/Gemini/oLlama. Unknown providers render '?'.
# Per-session provider indicator — shown on the header button users
# click to change provider for this chat only. The leading ▾ is a
# safe geometric glyph (U+25BE, no VS16 variant) signalling "click
# to pick"; full names beat the old S/O/A/G/L letters for
# discoverability without overflowing the 12-char button min-width.
_PROVIDER_INDICATORS = {
    "servonaut": "▾ Servonaut",  # not-ui: product name
    "openai":    "▾ OpenAI",  # not-ui: product name
    "anthropic": "▾ Anthropic",  # not-ui: product name
    "gemini":    "▾ Gemini",  # not-ui: product name
    "ollama":    "▾ Ollama",  # not-ui: product name
}
_PROVIDER_INDICATOR_DEFAULT = tr("▾ Provider")

_MONTHS = (
    trc("short month", "Jan"),
    trc("short month", "Feb"),
    trc("short month", "Mar"),
    trc("short month", "Apr"),
    trc("short month", "May"),
    trc("short month", "Jun"),
    trc("short month", "Jul"),
    trc("short month", "Aug"),
    trc("short month", "Sep"),
    trc("short month", "Oct"),
    trc("short month", "Nov"),
    trc("short month", "Dec"),
)

# Settings category (``PanelSpec.id``) where AI providers are configured.
_AI_PROVIDER_SETTINGS_PANEL = "ai_provider"

# Stats-bar wording for the chat tool guard level (same names as the
# AI Chat settings panel).
_TOOL_GUARD_LABELS = {
    "readonly": trc("guard level", "read-only"),
    "standard": trc("guard level", "standard"),
    "dangerous": trc("guard level", "dangerous"),
}

# Footer wording for what the server says about the hosted balance.
_BALANCE_STATES = {
    "ok": trc("balance state", "Available"),
    "degraded": trc("balance state", "Running low (faster model)"),
    "blocked": trc("balance state", "Paused"),
}

# Mic button labels. Plain ASCII only — emoji carrying the U+FE0F
# variation selector (the microphone glyph is one) corrupt row rendering
# in several terminals.
# Microphone affordance glyphs. U+1F3A4 is emoji-presentation by default,
# so it needs no VS16 variant selector — the selector is what corrupts row
# rendering in some terminals, so it must never be appended here.
_MIC_IDLE = "\U0001F3A4"
_MIC_RECORDING = "⏹"

# Braille spinner shown on the mic button and in the stats bar while the
# model decodes. Transcription is several seconds of silence otherwise, and
# a frozen button reads as a hang.
_SPINNER_FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
_SPINNER_INTERVAL = 0.1

# Speaking indicator glyph for the stats bar. U+1F50A is emoji-presentation
# by default, so — exactly like the microphone above — it must never carry
# a VS16 variant selector, which corrupts row rendering in some terminals.
_SPEAKER_ACTIVE = "\U0001F50A"

# Conversation-mode affordance glyphs. The headphone (U+1F3A7) is
# emoji-presentation by default like the microphone and speaker above, so
# it needs — and must never be given — a VS16 variant selector. The state
# glyphs are plain text-presentation characters for the same reason.
_CONVO_IDLE = "\U0001F3A7"
_CONVO_STATE_GLYPHS = {
    "listening": "◉",  # ◉ fisheye — the mic is hot
    "thinking": "◌",   # ◌ dotted circle — a turn is in flight
    "speaking": "♪",   # ♪ eighth note — the reply is playing
}

# Key the conversation toggle is bound to. Named in user-facing copy, so
# one definition keeps the binding and every hint in lockstep.
_CONVO_TOGGLE_KEY = "ctrl+n"


def _reset_text(resets_at: str) -> str:
    """When the quota resets, as a whole sentence; ``""`` when it is not known."""
    from servonaut.utils.formatting import quota_reset

    kind, number = quota_reset(resets_at)
    if kind == "days":
        return trn("resets in {count} day", "resets in {count} days", count=number)
    if kind == "hours":
        return tr("resets in {hours}h", hours=number)
    return {
        "overdue": tr("reset overdue"), "today": tr("resets today"), "tomorrow": tr("resets tomorrow"),
    }.get(kind, "")


def _member_limit(balance: Any) -> str:
    """What a team member may spend, as "$5.00 ($1.00 used)", or ``""`` without a limit."""
    limit, spent = balance.human_display("member_limit"), balance.human_display("member_spent")
    return tr("{limit} ({spent} used)", limit=limit, spent=spent) if limit and spent else limit


def conversation_button_label(state: str) -> str:
    """The glyph the conversation button should show for *state*.

    Pure so the glyph mapping (and its no-VS16 guarantee) is testable
    without a mounted panel. Unknown states render the idle glyph — a
    wrong label beats a crashed repaint.
    """
    return _CONVO_STATE_GLYPHS.get(state, _CONVO_IDLE)


def conversation_status_markup(state: str) -> str:
    """Stats-bar fragment describing the conversation loop's state.

    Pure for the same reason as :func:`resolve_spoken_reply`: the wording
    per state is a decision worth pinning without widgets. Returns an
    empty string when the loop is idle so the caller can skip the slot.
    Every fragment names the key that leaves the state — an affordance
    nobody can discover is not one.
    """
    glyph = _CONVO_STATE_GLYPHS.get(state, "")
    if state == "listening":
        text = tr("Listening — {key} stops", key=_CONVO_TOGGLE_KEY)
        return f"[$text-success]{glyph} {text}[/$text-success]"
    if state == "thinking":
        text = tr("Conversation — waiting for the reply")
        return f"[$text-warning]{glyph} {text}[/$text-warning]"
    if state == "speaking":
        text = tr("Conversation — speaking, {key} interrupts", key=_CONVO_TOGGLE_KEY)
        return f"[$text-accent]{glyph} {text}[/$text-accent]"
    return ""


def resolve_conversation_start(
    *,
    voice_enabled: bool,
    input_available: bool,
    input_reason: str = "",
    stt_model_ok: bool = True,
    vad_model_ok: bool = False,
    output_available: bool = False,
    output_reason: str = "",
    tts_enabled: bool = True,
) -> str:
    """Decide whether the hands-free loop may start, or say what is missing.

    Pure: the caller resolves every probe (they block, so they run on a
    worker) and this function only orders the verdicts into the one
    user-fit message worth showing. Returns an empty string when the loop
    may start. The checks are ordered by setup order — capture before
    detection before playback — so the message always names the FIRST
    unmet requirement, mirroring the Settings readiness card.

    With ``tts_enabled`` False the playback checks are skipped entirely:
    replies are never spoken (``resolve_spoken_reply`` gates on the same
    flag), so demanding the synthesis packages and model would force a
    ~126 MB download the session will never use. The loop then runs as a
    hands-free dictation cycle — listen, send, listen.
    """
    if not voice_enabled:
        return tr(
            "Voice input is switched off — enable it in "
            "Settings > Voice input first."
        )
    if not input_available:
        if input_reason:
            return tr("{reason} — see Settings > Voice input.", reason=input_reason)
        return tr("Voice input is unavailable — see Settings > Voice input.")
    if not stt_model_ok:
        return tr(
            "The dictation model is not downloaded yet — "
            "download it in Settings > Voice input."
        )
    if not vad_model_ok:
        return tr(
            "The voice-detection model is not downloaded yet — "
            "download it in Settings > Voice input."
        )
    if tts_enabled and not output_available:
        if output_reason:
            return tr("{reason} — see Settings > Voice input.", reason=output_reason)
        return tr("Speech output is unavailable — see Settings > Voice input.")
    return ""


def resolve_transcript_action(
    text: Optional[str],
    *,
    modal_blocking: bool,
    thinking: bool,
) -> str:
    """Decide what to do with a conversation-mode transcript.

    Pure so the safety matrix is testable without widgets. Returns one of:

    - ``"drop_empty"``: nothing worth sending; resume listening silently.
    - ``"drop_modal"``: a modal (any confirmation included) is on the
      screen stack. The utterance is dropped, never queued — a transcript
      must not be delivered anywhere near a confirmation flow.
    - ``"drop_busy"``: a chat turn is already streaming; the in-flight
      turn keeps driving the loop, the utterance is dropped.
    - ``"send"``: deliver through the ordinary send path.
    """
    if not text or not text.strip():
        return "drop_empty"
    if modal_blocking:
        return "drop_modal"
    if thinking:
        return "drop_busy"
    return "send"


def is_modal_blocking(screen_stack: Any) -> bool:
    """Whether any modal screen sits on *screen_stack*.

    The generic predicate for "a blocking interaction is up": every
    confirmation surface in the app subclasses ``ModalScreen``, so the
    isinstance check covers all present and future confirms without an
    allowlist that could silently miss a new one. Kept pure (the caller
    passes the stack) so tests can drive it with fake stacks.
    """
    from textual.screen import ModalScreen

    try:
        return any(isinstance(screen, ModalScreen) for screen in screen_stack)
    except Exception:  # noqa: BLE001 — an unreadable stack must fail SAFE
        logger.debug("could not inspect the screen stack", exc_info=True)
        return True


def _stop_orphaned_conversation(service: Any, *, timeout: float = 10.0) -> None:
    """Stop a conversation loop whose start worker was cancelled mid-start.

    Runs on a plain daemon thread. ``service.start()`` keeps running on
    its executor thread after the awaiting worker is cancelled, so the
    orphan may not have reached LISTENING yet — a stop issued too early
    would no-op and the mic would still open afterwards. Poll briefly for
    the start to land (or for the start to have failed, leaving IDLE for
    good), then stop. ``stop()`` is documented never to raise and to
    no-op when idle, so the worst outcome of the timeout path is exactly
    today's behaviour: the idle timeout closes the mic.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            state = getattr(service, "state", None)
        except Exception:  # noqa: BLE001 — a probe fault must not kill the abort
            break
        if getattr(state, "value", state) != "idle":
            break
        time.sleep(0.1)
    try:
        service.stop()
    except Exception:  # noqa: BLE001 — stop() is documented never to raise
        logger.debug("orphaned conversation stop failed", exc_info=True)


def resolve_spoken_reply(
    text: Optional[str],
    *,
    tts_enabled: bool,
    demo_mode: bool = False,
    scrub: Optional[Any] = None,
) -> str:
    """Decide what, if anything, of a finished reply should be spoken.

    Pure so the decision matrix is testable without a mounted panel: no
    widget access, no service probing — availability is the speaking
    worker's concern, this is only about the text.

    Args:
        text: The final assistant message, markdown and all.
        tts_enabled: The ``voice.tts_enabled`` config flag.
        demo_mode: Whether demo-mode redaction is active. Spoken audio is
            an output surface like the screen: an address read aloud
            survives into a recording just as surely as one rendered.
        scrub: The redactor's ``scrub_stream`` callable, when one exists.

    Returns:
        The text to hand to the voice output service, or an empty string
        when nothing should be spoken. Error placeholders (``Error: …``)
        and the parenthetical fallback bubbles (``(no response)``,
        ``(model ran N tools …)``) are never spoken — they are UI
        furniture, not prose. In demo mode a missing or failing redactor
        fails closed: no scrub, no speech.
    """
    if not tts_enabled or not text:
        return ""
    stripped = text.strip()
    if not stripped or stripped.startswith("Error:"):  # not-ui: stored message prefix
        return ""
    if stripped.startswith("(") and stripped.endswith(")"):
        return ""
    if demo_mode:
        if not callable(scrub):
            return ""
        try:
            scrubbed = scrub(stripped)
        except Exception:  # noqa: BLE001 — fail closed rather than leak audio
            logger.debug("demo-mode scrub failed before speech", exc_info=True)
            return ""
        if not isinstance(scrubbed, str):
            return ""
        stripped = scrubbed.strip()
    return stripped


def resolve_spoken_sentence(
    sentence: str,
    *,
    demo_mode: bool = False,
    scrub: Optional[Any] = None,
) -> str:
    """Gate one mid-stream sentence before it is enqueued for speech.

    The streaming sibling of :func:`resolve_spoken_reply`, minus the
    checks that only make sense on a finished message: ``tts_enabled``
    was already checked when streaming speech was armed for the turn,
    and the error/placeholder-bubble filters do not apply — token text
    is by definition prose, and error paths silence the whole session
    instead. What every emitted sentence still needs is the demo-mode
    scrub: spoken audio survives into a recording just as surely as a
    rendered address, and a missing or failing redactor fails CLOSED.

    Returns:
        The text to enqueue, or an empty string to skip the sentence.
    """
    if not sentence or not sentence.strip():
        return ""
    stripped = sentence.strip()
    if demo_mode:
        if not callable(scrub):
            return ""
        try:
            scrubbed = scrub(stripped)
        except Exception:  # noqa: BLE001 — fail closed rather than leak audio
            logger.debug("demo-mode scrub failed before speech", exc_info=True)
            return ""
        if not isinstance(scrubbed, str):
            return ""
        stripped = scrubbed.strip()
    return stripped


def _respond_by(value: Any) -> Optional[float]:
    """The paused turn's continue deadline from a ``tool_call`` event, if any.

    The provider adds it (a :func:`time.monotonic` value) to calls of a turn
    the service paused; anything else means the turn is not paused.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if math.isfinite(value) else None

# Cap on the speech-to-text vocabulary hint. Whisper-family models treat
# the initial prompt as leading context and degrade once it dominates the
# window, so the fleet's server names are truncated at whole-name
# boundaries rather than padded to the limit.
_VOICE_PROMPT_MAX_CHARS = 200


class ChatPanel(ButtonKeysMixin, Widget):
    """Right-docked sidebar for chatting with the Servonaut DevOps assistant."""

    BINDINGS = [
        # priority=True so this wins over TextArea's own Enter binding
        # (which inserts a newline before the event ever bubbles up).
        # check_action() scopes it to the chat input, so Enter on the
        # panel's buttons still activates them normally.
        Binding("enter", "send_from_input", tr("Send"), show=False, priority=True),
        # A terminal delivers key presses only — there is no key-up event,
        # so this toggles capture rather than holding it. ctrl+t is free
        # across the app and is not printable, so it survives TextArea's
        # key capture while the chat input has focus.
        Binding("ctrl+t", "toggle_mic", tr("Voice"), show=False, priority=True),
        # Interrupts a spoken reply. Chosen for the same reasons as ctrl+t:
        # unused elsewhere in the app, not printable (survives TextArea's
        # key capture with priority=True), and free of terminal-level
        # meaning — unlike ctrl+b (tmux prefix) or ctrl+q (XON). A no-op
        # when nothing is being spoken.
        Binding("ctrl+o", "stop_speaking", tr("Stop speech"), show=False, priority=True),
        # Hands-free conversation toggle. ctrl+n is free across the app
        # and is NOT bound by TextArea (unlike ctrl+k/u/w/d/f/y/z, which
        # are its editing keys), so priority=True cannot shadow an edit
        # while the chat input has focus. ctrl+shift chords were rejected:
        # legacy terminals cannot report them and several emulators eat
        # ctrl+shift+t for their own tab handling. Keep the key in
        # _CONVO_TOGGLE_KEY so the stats-bar hints stay truthful.
        Binding(
            _CONVO_TOGGLE_KEY, "toggle_conversation", tr("Conversation"),
            show=False, priority=True,
        ),
        # Escape interrupts a spoken conversation reply. Gated hard by
        # check_action to conversation-SPEAKING only, so everywhere else
        # the key falls through untouched to whatever screen binding owns
        # it (closing modals, popping screens).
        Binding(
            "escape", "convo_interrupt", tr("Interrupt reply"),
            show=False, priority=True,
        ),
        # Header and banner buttons. priority=True so they work while the chat
        # input has focus; the keycaps live in the tooltips because the header
        # row has no room for them at the panel's narrowest width. f5-f8 belong
        # to the Files screen. The pinned-error keys act only while that banner
        # is shown (check_action asks the mixin).
        Binding("f4", "press_button('btn-chat-new')", tr("New chat"), show=False, priority=True),
        Binding("f9", "press_button('btn-chat-history')", tr("History"), show=False, priority=True),
        Binding("f12", "press_button('btn-chat-provider')", tr("Provider"), show=False, priority=True),
        Binding(
            "ctrl+r", "press_button('btn-pinned-resubscribe')", tr("Resubscribe"),
            show=False, priority=True,
        ),
        Binding(
            "ctrl+l", "press_button('btn-pinned-add-provider')", tr("Add a provider"),
            show=False, priority=True,
        ),
    ]

    # Debounce: stale_modules results cached 2 seconds per (instance_id, provider) key.
    _STALE_CACHE_TTL = 2.0

    # Voice capture flags. ``_recording`` gates the mic toggle;
    # ``_transcribing`` keeps the button disabled while the blocking
    # speech-to-text call runs on a worker thread; ``_starting`` covers the
    # equally blocking device-open worker, which a key binding could
    # otherwise re-enter before the capture is live. ``_mic_unavailable``
    # remembers a failed availability probe so the button is not silently
    # re-enabled by an unrelated repaint. Class-level defaults so the stats
    # bar stays renderable on a panel built without ``__init__``.
    _recording: bool = False
    _transcribing: bool = False
    _starting: bool = False
    _mic_unavailable: bool = False
    # Spinner animation state for the transcription wait. The timer handle is
    # class-defaulted to None so ``_stop_spinner`` is safe on a panel that
    # never started one.
    _spinner_timer: Optional[Any] = None
    _spinner_frame: int = 0
    # Spoken-reply state. ``_speaking`` drives the stats-bar indicator;
    # ``_speak_seq`` lets a superseded speak worker tell that a newer one
    # owns the flag, so its teardown cannot wipe an indicator that the
    # replacement utterance just lit. Class-level defaults so the stats
    # bar stays renderable on a panel built without ``__init__``.
    _speaking: bool = False
    _speak_seq: int = 0
    # Streaming-speech state for the Servonaut SSE path, armed per turn.
    # ``_turn_chunker`` accumulates token deltas into sentences;
    # ``_turn_speech_session`` is the output service's utterance session
    # once the first sentence started it; ``_turn_speech_suppressed``
    # remembers a failed availability probe so a turn does not re-probe
    # on every sentence. Class-level defaults so the decision helpers
    # are safe on a panel built without ``__init__``.
    _turn_chunker: Optional[Any] = None
    _turn_speech_session: Optional[Any] = None
    _turn_speech_suppressed: bool = False
    # Conversation-mode state. ``_conversation_active`` is the session
    # opt-in (the toggle key or the config default flipped it on);
    # ``_conversation_state`` mirrors the loop's state machine as a plain
    # string so the stats bar can render it. Class-level defaults so the
    # stats bar stays renderable on a panel built without ``__init__``.
    _conversation_active: bool = False
    _conversation_state: str = "idle"
    # Text already in the input box when a streaming dictation started.
    # Partials replace each other, so they are rendered after this prefix
    # rather than on top of whatever the user had typed.
    _partial_prefix: str = ""
    _collapsed: bool = False
    _voice_generation: int = 0
    _content_focus: Optional[Widget] = None
    _turn_target: Optional[Tuple[Optional[dict], str]] = None
    _turn_muted: bool = False
    _capture_pending: bool = False
    _conversation_starting: bool = False

    def __init__(self, **kwargs) -> None:
        super().__init__(id="chat-panel", **kwargs)
        self._session = None  # type: Optional[object]
        # The own-key chat session whose standard tool calls the user allowed
        # all at once ("Allow all for this chat"); never saved.
        self._tools_allowed_for = None  # type: Optional[object]
        self._thinking = False
        self._total_tokens = 0
        self._total_cost = 0.0
        self._model = ""
        # Cache for stale module lookups: key → (timestamp, result)
        self._stale_cache: Dict[tuple, tuple] = {}
        # What the last lookup of team-shared memory found, by server id:
        # only its state, the team names and the lock reason (never the
        # teammates' modules). The banner reads it without any IO.
        self._team_lookups: Dict[str, Any] = {}

        # Wave-3 (T10) — upstream-unavailable watcher state. Stores
        # monotonic timestamps of every ``upstream_unavailable`` event;
        # pruned to the trailing 60s window on every check.
        self._upstream_failures: List[float] = []
        # Session-only provider override (T10 fallback prompt result).
        # NOT persisted — does not mutate ``ai.provider_preference``.
        self._session_provider_override: Optional[str] = None
        # Last seen quota / fallback flags from a usage event (rendered
        # in the chat-stats line).
        self._last_fallback_used: bool = False
        self._last_debit_micros: int | None = None
        self._last_debit_display: str | None = None
        self._last_soft_capped: bool = False
        # Per-turn counter — incremented for every ``tool_call`` SSE
        # event the server emits during the current turn. Used by
        # :meth:`_finalise_servonaut_turn` to write a more informative
        # fallback when ``accumulated`` is empty (model emitted only
        # tool calls and the server's continuation never produced
        # follow-up text).
        self._turn_tool_calls: int = 0
        self._last_hard_capped: bool = False
        # Track which conversation we're streaming for (Servonaut path).
        self._remote_conversation_id: Optional[str] = None
        # B1 — pinned-error state. When the provider resolver decides
        # there's no usable provider (lapsed sub + nothing else
        # configured), we disable the input and render a banner with
        # /Resubscribe/ + /Add a provider/ buttons. Cleared the moment
        # the resolver returns a healthy provider again.
        self._pinned_error_active: bool = False
        # B2 — one-shot modal push state per session. Once we've shown
        # the first-run / empty-state modal we don't reshow it on
        # subsequent ``_check_provider_decision_events`` calls.
        self._first_run_modal_shown: bool = False
        self._empty_state_modal_shown: bool = False

    def compose(self) -> ComposeResult:
        with Horizontal(id="chat-restore-controls"):
            yield LinkButton(tr("Restore chat"), id="btn-chat-restore")
            yield LinkButton(tr("End chat"), id="btn-chat-end", tooltip=tr("End chat and stop its reply · F3"))
        with Vertical(id="chat-inner"):
            # Header with logo and controls
            with Vertical(id="chat-header"):
                yield Static(SERVONAUT_LOGO, id="chat-logo")
                with Horizontal(id="chat-controls"):
                    yield Button(
                        tr("New chat"), id="btn-chat-new", classes="chat-btn",
                        tooltip=tr("Start a new chat · F4"),
                    )
                    yield Button(
                        tr("History"), id="btn-chat-history", classes="chat-btn",
                        tooltip=tr("Saved chats · F9"),
                    )
                    # Per-session provider indicator (S/O/A/G/L). Click
                    # to open the picker and override for this session
                    # only — does NOT mutate ai.provider_preference.
                    yield Button(
                        _PROVIDER_INDICATOR_DEFAULT,
                        id="btn-chat-provider",
                        classes="chat-btn",
                        tooltip=tr("Choose the provider for this chat · F12"),
                    )
                    yield Button(tr("End chat"), id="btn-chat-close", classes="chat-btn error")
            # Session history list (hidden by default)
            with VerticalScroll(id="chat-history-list", classes="hidden"):
                yield Static(tr("[dim]No saved chats[/dim]"), id="chat-history-empty")
            # Stale-memory banner (hidden until staleness detected)
            yield Static("", id="chat-memory-banner", classes="hidden")
            # T4.5 / T10 banner (paying-twice / capability / upstream flaky).
            # Hidden until the resolver / watcher emits a banner event.
            yield Static("", id="chat-banner", classes="hidden")
            # B1 — pinned-error banner: shown when the resolver can't pick
            # a usable provider (lapsed sub + nothing else configured).
            # Two buttons inside a Horizontal so users can resubscribe or
            # open Settings without leaving the chat panel. Hidden until
            # PINNED_ERROR_NO_PROVIDER fires.
            with Horizontal(id="chat-pinned-error-banner", classes="hidden"):
                ended = tr(
                    "[$text-error]Servonaut AI subscription ended and no other "
                    "provider is configured.[/$text-error]"
                )
                remedy = tr(
                    "Resubscribe or add an OpenAI / Anthropic / Gemini / "
                    "Ollama provider to keep chatting."
                )
                yield Static(f"{ended}\n{remedy}", id="chat-pinned-error-text")
                with Horizontal(id="chat-pinned-error-actions"):
                    yield Button(
                        tr("Resubscribe"),
                        id="btn-pinned-resubscribe",
                        variant="primary",
                        tooltip=tr("Resubscribe to Servonaut AI · ctrl+r"),
                    )
                    yield Button(
                        tr("Add a provider"),
                        id="btn-pinned-add-provider",
                        tooltip=tr("Add an AI provider in Settings · ctrl+l"),
                    )
            # Message area
            yield VerticalScroll(id="chat-messages")
            with Vertical(id="chat-composer"):
                # Stats bar
                yield Static("", id="chat-stats")
                # Quota footer (T3) — Servonaut-only; hidden for user-keyed providers.
                yield Static("", id="chat-quota-footer", classes="hidden")
                # Input row
                with Horizontal(id="chat-input-row"):
                    editor = TextArea("", id="chat-input", soft_wrap=True, tab_behavior="focus")
                    editor.border_title = tr("Message")
                    yield editor
                    yield Button(
                        _MIC_IDLE, id="btn-chat-mic",
                        tooltip=tr("Voice input ({key})", key="ctrl+t"),
                    )
                    yield Button(
                        _CONVO_IDLE, id="btn-chat-convo",
                        tooltip=tr("Hands-free conversation ({key})", key=_CONVO_TOGGLE_KEY),
                    )
                    yield Button(
                        "➤", id="btn-chat-send", variant="primary",
                        tooltip=tr("Send message (enter)"),
                    )

    def on_mount(self) -> None:
        """Load or create a chat session when mounted."""
        self._start_or_resume_session()
        self._update_stats()
        self._update_memory_banner()
        # Wave-3: render banners (paying-twice / capability) and update
        # provider indicator once the panel is composed.
        self._check_provider_decision_events()
        self._update_provider_indicator()
        self._update_quota_footer()
        self._sync_mic_affordance()
        self._maybe_autostart_conversation()

    def on_unmount(self) -> None:
        """Drop a live capture so closing the panel can't leave the mic open."""
        self._collapsed = True
        self._tools_allowed_for = None
        self._voice_generation += 1
        # Unconditional: a panel closed while the model was still decoding
        # has no capture to cancel but does have a timer to stop — and a
        # reply still being read aloud must not outlive the panel either.
        self._stop_spinner()
        # The conversation loop first: it owns capture AND playback, and a
        # panel that closes mid-conversation must not leave either running.
        self._teardown_conversation()
        self._interrupt_speech()
        if not self._recording and not self._starting:
            return
        self._recording = False
        self._transcribing = False
        self._starting = False
        try:
            service = getattr(self.app, "voice_input_service", None)
        except Exception:  # noqa: BLE001 — no active app during teardown
            return
        if service is not None:
            service.cancel_recording()

    def close_panel(self) -> None:
        """Hide the panel, then remove it. The only sanctioned close path.

        Removal is asynchronous, and a repaint that reaches the input
        TextArea while its styles are being detached crashes deep in the
        framework (KeyError on the widget's component classes). Voice
        makes that window easy to hit: dictation partials and
        conversation-state updates arrive from worker threads and can
        land mid-removal. Hiding first takes the whole subtree out of
        the render set, so a late write updates state harmlessly instead
        of scheduling the fatal repaint.
        """
        self._collapsed = True
        self._tools_allowed_for = None
        self._voice_generation += 1
        self._restore_content_focus()
        screen = self.screen if self.is_attached else None
        self.display = False
        if screen is not None:
            # A nested parent's layout message may reach the screen after
            # its next paint; retire our subtree before component teardown.
            screen.refresh(layout=True)
        removal = self.remove()
        sync = getattr(screen, "sync_workspace_controls", None)
        if sync is not None:
            async def sync_after_removal() -> None:
                await removal
                if screen.is_attached:
                    sync()

            screen.call_later(sync_after_removal)

    def collapse_panel(self) -> None:
        """Hide conversation content while its text turn remains mounted."""
        from servonaut.widgets.workspace.screen import WorkspaceScreen

        # Native screen copy must not target the transcript after it is hidden.
        # Retain selections outside this panel and the editor's own selection.
        screen = self.screen
        remaining = {
            widget: selection for widget, selection in screen.selections.items()
            if widget is not self and self not in widget.ancestors
        }
        # End even a just-started drag, before its first range is published.
        screen.clear_selection()
        screen.selections = remaining
        self._collapsed = True
        self._tools_allowed_for = None
        self._voice_generation += 1
        self._speak_seq += 1
        self._turn_muted = True
        self.set_class(not isinstance(self.screen, WorkspaceScreen), "--compact-collapsed")
        self._restore_content_focus()
        self.display = not isinstance(self.screen, WorkspaceScreen)
        self._stop_spinner()
        self._teardown_conversation()
        self._abort_turn_speech()
        self._turn_speech_suppressed = True
        self._interrupt_speech()
        owned_capture = self._recording or self._starting or self._transcribing
        self._starting = False
        self._set_mic_state(recording=False, transcribing=False)
        if owned_capture:
            service = getattr(self.app, "voice_input_service", None)
            if service is not None:
                service.cancel_recording()
            self.app.notify(
                tr("Dictation stopped. Your draft was kept."),
                severity="information",
                markup=False,
            )
        self._sync_convo_button()
        self._sync_workspace_controls()

    def restore_panel(self) -> None:
        """Restore this same conversation without restarting microphone input."""
        self._collapsed = False
        self.remove_class("--compact-collapsed")
        self.display = True
        self.focus_input()
        self._sync_workspace_controls()

    def _restore_content_focus(self) -> None:
        """Return a hidden or ending panel's focus to visible screen content."""
        if not self.is_attached or not self.has_focus_within:
            return
        prepare = getattr(self.screen, "prepare_chat_hide", None)
        if prepare is not None and prepare(self._content_focus):
            return
        previous = self._content_focus
        if (previous is not None and previous.is_attached
                and previous.screen is self.screen and previous.focusable
                and previous.region):
            previous.focus()
            return
        selector = self.screen.AUTO_FOCUS
        if selector:
            for widget in self.screen.query(selector):
                if widget.focusable and widget not in self.walk_children() and widget.region:
                    widget.focus()
                    return
        self.screen.focus_next()

    def _sync_workspace_controls(self) -> None:
        """Update external activity/actions only while attached to a screen."""
        if getattr(self, "_parent", None) is None:
            return
        sync = getattr(self.screen, "sync_workspace_controls", None)
        if sync is not None:
            sync()

    def _voice_is_current(self, generation: int) -> bool:
        """A collapse retires delayed audio work even after a quick restore."""
        return not self._collapsed and generation == self._voice_generation

    def focus_input(self) -> None:
        """Focus the chat input field."""
        self.call_after_refresh(self._do_focus_input)

    def _do_focus_input(self) -> None:
        if self._collapsed:
            return
        try:
            self.query_one("#chat-input", TextArea).focus()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Focus failed on chat input", exc_info=True)
        self._update_memory_banner()

    # ------------------------------------------------------------------
    # Memory banner + instance resolution
    # ------------------------------------------------------------------

    def _parse_at_prefix(self, text: str) -> Tuple[Optional[dict], str]:
        """Extract an ``@<id-or-name>`` prefix from *text*.

        If the first whitespace-delimited token starts with ``@``, the token
        (without the ``@``) is looked up via ``self.app.resolve_instance``.
        The prefix is stripped from the returned text only when a match is
        found.

        Args:
            text: Raw input string from the chat input field.

        Returns:
            Tuple of (instance_dict_or_None, effective_text).

        Raises:
            AmbiguousInstanceError: The name matches several servers; the
                turn must not silently go to another one.
        """
        parts = text.split(None, 1)
        if not parts or not parts[0].startswith("@"):
            return None, text
        token = parts[0][1:]  # strip leading @
        rest = parts[1] if len(parts) > 1 else ""
        try:
            resolve = getattr(self.app, "resolve_instance", None)
            if resolve is not None:
                inst = resolve(token)
            else:
                # Fallback: linear scan of self.app.instances
                needle = token.lower()
                inst = next(
                    (
                        i for i in getattr(self.app, "instances", [])
                        if (
                            i.get("id", "").lower() == needle
                            or i.get("name", "").lower() == needle
                        )
                    ),
                    None,
                )
        except AmbiguousInstanceError:
            raise
        except Exception:
            return None, text
        if inst is None:
            return None, text
        return inst, rest

    def _ambiguous_reference(self, text: str) -> Optional[AmbiguousInstanceError]:
        """The error when *text* starts with an ``@name`` several servers share."""
        try:
            self._parse_at_prefix(text)
        except AmbiguousInstanceError as exc:
            return exc
        return None

    def _resolve_active_instance(self, text: str) -> Tuple[Optional[dict], str]:
        """Determine the active instance and strip any ``@`` prefix from text.

        Resolution order:
        1. ``@<token>`` prefix in *text* → ``_parse_at_prefix``.
        2. ``InstanceTable.get_selected_instance()`` on the current screen.

        Args:
            text: Raw input string.

        Returns:
            Tuple of (instance_dict_or_None, text_to_send).
        """
        inst, stripped = self._parse_at_prefix(text)
        if inst is not None:
            return inst, stripped

        # Fallback 1: selected row in the instance table
        try:
            from servonaut.widgets.instance_table import InstanceTable
            table = self.app.screen.query_one(InstanceTable)
            selected = table.get_selected_instance()
            if selected:
                return selected, text
        except Exception:
            pass

        # Fallback 2: screen's own _instance attribute (e.g. ServerActionsScreen)
        try:
            screen_instance = getattr(self.app.screen, "_instance", None)
            if screen_instance is not None:
                return screen_instance, text
        except Exception:
            pass

        return None, text

    def refresh_after_demo_toggle(self) -> None:
        """Redraw what the panel shows after demo mode was switched.

        The banner at once; the conversation too, unless a turn is running:
        a rebuild would drop the reply being streamed, and the turn redraws
        the conversation when it ends.
        """
        self._update_memory_banner()
        if not self._thinking:
            self._refresh_messages()

    def _update_memory_banner(self) -> None:
        """Show or hide the stale-memory banner based on the current instance."""
        try:
            banner = self.query_one("#chat-memory-banner", Static)
        except Exception:
            return

        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            banner.add_class("hidden")
            return

        # Resolve instance without consuming input text (use empty string for prefix check)
        inst, _ = self._resolve_active_instance("")
        if inst is None:
            banner.add_class("hidden")
            return

        # Demo mode redacts the fleet rows in place: memory is kept under the
        # real server, so it is looked up there and only its stand-in shown.
        inst = connection_instance(self.app, inst) or inst
        instance_id = inst.get("id") or ""
        instance_name = inst.get("name") or ""
        provider = instance_provider(inst)
        shown_id = escape_markup(display_text(self.app, instance_id))

        try:
            config = self.app.config_manager.get()
            config_memory = getattr(config, "memory", None)
        except Exception:
            banner.add_class("hidden")
            return

        if config_memory is None or not config_memory.enabled:
            banner.add_class("hidden")
            return

        # Check by both id and name so name-based overrides fire correctly.
        if config_memory.is_instance_disabled(instance_id, instance_name):
            banner.add_class("hidden")
            return

        # Start (never await) the refresh of the team grant listings, so the
        # first turn already has them.
        self._warm_team_grants(inst)

        # What the last lookup of team-shared memory found: stored state
        # only, never IO (this runs on every render).
        team_line = self._team_banner_line(instance_id)
        if team_line:
            team_line = "\n" + team_line

        # Detect the "no memory yet" case first — this is the user's most
        # common trip-up: they ask a question about a server the agent has
        # never probed, and the chat answers blind.  Offer a one-click build.
        try:
            stored_modules = memory_service.get_all_modules(instance_id, provider)
        except Exception:
            stored_modules = {}
        if not stored_modules:
            missing = tr(
                "[$text-accent]🧠 No memory yet for[/$text-accent] [bold]{server}[/bold].",
                server=shown_id,
            )
            offer = tr("Build one and I can answer instantly without SSH round-trips.")
            build = tr("Build now")
            banner.update(
                f"{missing} {offer} [@click=action_build_memory]{build}[/]" + team_line
            )
            banner.remove_class("hidden")
            return

        cache_key = (instance_id, provider)
        now = time.monotonic()
        cached = self._stale_cache.get(cache_key)
        if cached is not None and (now - cached[0]) < self._STALE_CACHE_TTL:
            stale = cached[1]
        else:
            try:
                stale = memory_service.stale_modules(instance_id, provider)
            except Exception:
                banner.add_class("hidden")
                return
            self._stale_cache[cache_key] = (now, stale)

        if not stale:
            if team_line:
                banner.update(team_line.lstrip("\n"))
                banner.remove_class("hidden")
            else:
                banner.add_class("hidden")
            return

        module_list = trc("between items of a list", ", ").join(escape_markup(m) for m in stale)
        outdated = tr(
            "[$text-warning]Memory is stale for[/$text-warning] [bold]{server}[/bold] "
            "(modules: {modules}).",
            server=shown_id, modules=module_list,
        )
        refresh = tr("Refresh")
        banner.update(
            f"{outdated} [@click=action_refresh_memory]{refresh}[/]" + team_line
        )
        banner.remove_class("hidden")

    def _warm_team_grants(self, instance: Optional[Dict[str, Any]]) -> None:
        """Start the background refresh of the teams' grant listings.

        Runs when the panel shows a server context (mount, focus, a changed
        server) and only where a team lookup would be allowed: consent given,
        both toggles on, memory on for the server. The lookup itself starts
        nothing for a signed-out user or a plan without team memory. It only
        schedules a task: nothing here waits, and a failure is ignored.
        """
        try:
            tools = getattr(self.app, "servonaut_tools", None)
            lookup = getattr(tools, "shared_memory_lookup", None)
            if lookup is None:
                return
            gate = self._memory_gate(instance, "", ask=False)
            if gate is None:
                return
            config_memory = gate[0]
            enabled = getattr(config_memory, "team_memory_ai_context_enabled", None)
            if not getattr(config_memory, "enabled", True) or not callable(enabled) or not enabled():
                return
            lookup.refresh_grants_soon()
        except Exception:  # noqa: BLE001 — a warm-up must never break the panel
            logger.debug("team grants not warmed", exc_info=True)

    def _team_banner_line(self, *instance_ids: str) -> str:
        """Markup line for the last team-memory lookup of a server, or ``""``.

        Reads the stored result only. Team names are demo-redacted and then
        escaped; the lock and timeout sentences carry no team name.
        """
        lookups = getattr(self, "_team_lookups", None) or {}
        lookup = next((lookups[i] for i in instance_ids if i and i in lookups), None)
        if lookup is None:
            return ""
        from servonaut.services.memory.shared_lookup import SharedMemoryLookup, SharedState

        label = self._team_label()
        lines: List[str] = []
        if lookup.state is SharedState.AVAILABLE:
            names = trc("between items of a list", ", ").join(
                escape_markup(label(n)) for n in lookup.teams if n
            )
            lines.append(
                tr("Using memory shared by {teams}", teams=names)
                if names else tr("Using memory shared by your team")
            )
            if lookup.private_matches:
                # One question at a time: the first team's, then the next.
                self._same_server_match = lookup.private_matches[0]
                question = tr("Matched by private address or local name only · same server?")
                lines.append(
                    f"[$text-warning][@click=action_same_server][u]{question}[/u][/][/$text-warning]"
                )
        else:
            text = SharedMemoryLookup.notice(lookup, "app")
            if text:
                lines.append(escape_markup(text))
        for team in lookup.withheld:
            lines.append(tr(
                "Not using {team}'s memory for {server}",
                team=escape_markup(label(team.team_name)),
                server=escape_markup(label(team.own_name)),
            ))
        return "\n".join(lines)

    def action_same_server(self) -> None:
        """Open the question for the team the banner names (the Memory screen's)."""
        match = getattr(self, "_same_server_match", None)
        if match is None:
            return
        from servonaut.screens.same_server_modal import ask_same_server

        memory_service = getattr(self.app, "memory_service", None)
        own_modules: Any = {}
        try:
            if memory_service is not None:
                own_modules = memory_service.get_all_modules(match.own_id, self._own_provider(match))
        except Exception:  # noqa: BLE001 — the summary is optional
            own_modules = {}
        ask_same_server(
            self.app, match, own_modules, None,
            lambda answer, match=match: self._same_server_answered(match, answer),
        )

    def _own_provider(self, match: Any) -> str:
        inst, _ = self._resolve_active_instance("")
        return instance_provider(inst) if isinstance(inst, dict) else "aws"

    def _same_server_answered(self, match: Any, answer: Optional[str]) -> None:
        """Save the answer and show it in the banner at once (the next turn follows it)."""
        if answer is None:
            return
        from dataclasses import replace

        from servonaut.services.memory.private_address import (
            WithheldTeam,
            private_match_notice,
            save_answer,
        )
        from servonaut.services.memory.shared_lookup import SharedLookup, SharedState

        try:
            save_answer(self.app.config_manager, match, answer == "same")
        except Exception as exc:  # noqa: BLE001 — say it, keep the chat
            logger.warning("Same-server answer not saved: %s", type(exc).__name__)
            self.app.notify(tr("Could not save your answer."), severity="error", markup=False)
            return
        stored = getattr(self, "_team_lookups", None) or {}
        for key, lookup in list(stored.items()):
            # Only the lookups this answer is about (another server's lookup
            # keeps its own question).
            if lookup is None or match not in lookup.private_matches:
                continue
            kept = tuple(m for m in lookup.private_matches if m != match)
            if answer == "same":
                shared = lookup.shared
                if shared is not None:
                    notice = private_match_notice(match)
                    shared = replace(shared, notices=tuple(n for n in shared.notices if n != notice))
                stored[key] = SharedLookup(
                    shared, lookup.state, lookup.lock_reason, lookup.teams, kept,
                    lookup.withheld,
                )
                continue
            # "Different server": none of that team's memory is used here.
            teams = tuple(t for t in lookup.teams if t != match.team_name)
            withheld = (*lookup.withheld, WithheldTeam(
                match.team_slug, match.team_name, match.own_id, match.own_name,
                match.team_id, match.shared_instance_id, match.shared_host, match.shared_port,
            ))
            state = lookup.state if teams else SharedState.NONE
            stored[key] = SharedLookup(
                None, state, lookup.lock_reason, teams, kept, withheld,
            )
        self._same_server_match = None
        self._update_memory_banner()

    def _team_label(self) -> Callable[[str], str]:
        """Maps a team name to what may be shown or sent: demo mode's stand-in."""
        app = self.app
        redaction = getattr(app, "redaction_service", None)
        if getattr(app, "demo_mode", False) and redaction is not None:
            return redaction.redact_name
        return lambda name: name

    def _memory_target(self) -> Optional[dict]:
        """The real server the memory banner acts on, or None after saying why.

        In demo mode the active row is a stand-in: the probe must reach the
        real server, and never one demo mode cannot name.
        """
        from servonaut.screens._demo_resolve import refuse_unresolved

        inst, _ = self._resolve_active_instance("")
        if inst is None:
            self.app.notify(tr("No active instance selected."), severity="warning")
            return None
        if refuse_unresolved(self.app, inst):
            return None
        return connection_instance(self.app, inst) or inst

    def action_refresh_memory(self) -> None:
        """Refresh stale memory for the currently active instance."""
        inst = self._memory_target()
        if inst is None:
            return
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            return
        self.run_worker(
            memory_service.refresh(inst),
            name="chat_memory_refresh",
        )

    def action_build_memory(self) -> None:
        """Build memory from scratch for the current instance.

        Triggered from the "No memory yet" banner.  Shares the refresh
        worker group so only one memory probe per chat session runs at a
        time, and clears the stale cache on completion so the banner
        updates to green without waiting for the next render tick.
        """
        inst = self._memory_target()
        if inst is None:
            return
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            return
        name = display_text(self.app, inst.get("name") or inst.get("id") or "server")
        self.app.notify(tr("🧠 Building memory for {server}…", server=name), markup=False)

        async def _build_then_refresh() -> None:
            try:
                if hasattr(memory_service, "build_report"):
                    report = await memory_service.build_report(inst)
                    if report.unsaved_message:
                        self.app.notify(
                            display_text(self.app, report.unsaved_message), severity="warning",
                            markup=False, timeout=20,
                        )
                    elif report.has_any_success:
                        self.app.notify(
                            trn(
                                "Memory built for {server}: {count} module.",
                                "Memory built for {server}: {count} modules.",
                                count=report.count, server=name,
                            ),
                            markup=False,
                        )
                    elif report.unreached_message:
                        # The message says why nothing was probed (a refused
                        # host key names the host and the recovery command).
                        self.app.notify(
                            display_text(self.app, report.unreached_message),
                            severity="error", markup=False, timeout=20,
                        )
                    else:
                        if report.overall_reason:
                            failed = tr(
                                "Memory build failed for {server} ({reason}). "
                                "Check SSH connectivity.",
                                server=name, reason=report.overall_reason,
                            )
                        else:
                            failed = tr(
                                "Memory build failed for {server} (unknown). "
                                "Check SSH connectivity.",
                                server=name,
                            )
                        self.app.notify(failed, severity="warning", markup=False)
                else:
                    await memory_service.refresh(inst)
                    self.app.notify(tr("Memory built for {server}.", server=name), markup=False)
            except Exception as exc:  # noqa: BLE001
                self.app.notify(
                    display_text(
                        self.app,
                        tr("Memory build failed for {server}: {error}", server=name, error=exc),
                    ),
                    severity="error",
                    markup=False,
                )
            finally:
                self._stale_cache.clear()
                self._update_memory_banner()

        self.run_worker(
            _build_then_refresh(),
            name="chat_memory_build",
            group="memory_refresh",
        )

    # ------------------------------------------------------------------
    # Welcome & stats
    # ------------------------------------------------------------------

    def _show_welcome(self) -> None:
        """Show a welcome message if the session is empty."""
        if self._session is None or len(self._session.messages) > 0:  # type: ignore[union-attr]
            return
        container = self.query_one("#chat-messages", VerticalScroll)
        intro = tr("Hello! I'm your DevOps assistant. I can help with:")
        topics = "\n".join(
            f"[dim]\u2022[/dim] {topic}"
            for topic in (
                tr("Server management & SSH issues"),
                tr("AWS operations & troubleshooting"),
                tr("Log analysis & debugging"),
                tr("Networking & security questions"),
                tr("CI/CD pipelines & containerization"),
            )
        )
        actions = tr(
            "I can also [bold]interact with your servers directly[/bold] \u2014\n"
            "list instances, check status, run commands, and view logs."
        )
        start = tr("[dim italic]Type a message below to get started.[/dim italic]")
        welcome = Static(
            f"{BOT_MARKER} [bold]Servonaut[/bold]\n\n"  # not-ui: product name
            f"{intro}\n\n{topics}\n\n{actions}\n\n{start}",
            classes="chat-message-assistant chat-welcome",
        )
        container.mount(welcome)

    def _update_stats(self) -> None:
        """Update the token/cost stats bar.

        Wave-3 additions:
        - Soft / hard cap badges via :func:`format_soft_cap_badge`.
        - Tool note when the active provider is a bring-your-own one:
          the guard level its tools run at, or "Tools off".
        """
        self._sync_workspace_controls()
        try:
            stats_widget = self.query_one("#chat-stats", Static)
        except Exception:
            return

        from servonaut.services.ai_balance import display_debit, safe_terminal_text

        model = safe_terminal_text(self._model)
        if model:
            parts = [tr("[dim]Model:[/dim] [bold]{model}[/bold]", model=escape_markup(model))]
        else:
            parts = [tr("[dim]Model:[/dim] [dim italic]not configured[/dim italic]")]

        # Voice status is derived from panel state on every repaint: this
        # method rebuilds the whole one-row bar, so an imperatively pushed
        # indicator would be wiped by the next caller.
        if self._recording:
            # TRANSLATORS: short for "recording", shown while the microphone is on.
            recording = tr("REC")
            parts.insert(0, f"[bold $text-error]● {recording}[/bold $text-error]")
        elif self._transcribing:
            frame = _SPINNER_FRAMES[self._spinner_frame % len(_SPINNER_FRAMES)]
            transcribing = tr("Transcribing…")
            parts.insert(0, f"[$text-warning]{frame} {transcribing}[/$text-warning]")
        # Speaking can overlap either capture state, so it gets its own
        # slot rather than the elif chain — and it names the interrupt
        # key, because an affordance nobody can discover is not one.
        # Suppressed while the conversation slot below already says
        # "speaking" — two Speaking badges would read as a glitch.
        if self._speaking and self._conversation_state != "speaking":
            speaking = tr("Speaking — {key} stops", key="ctrl+o")
            parts.insert(0, f"[$text-accent]{_SPEAKER_ACTIVE} {speaking}[/$text-accent]")
        # Conversation-mode state, derived on every repaint like the rest
        # of the voice slots. Inserted last so it renders first — while
        # the loop runs, its state is the panel's headline.
        convo_marker = conversation_status_markup(self._conversation_state)
        if convo_marker:
            parts.insert(0, convo_marker)

        if self._total_tokens > 0:
            parts.append(tr("[dim]Tokens:[/dim] {total}", total=f"{self._total_tokens:,}"))
        if self._total_cost > 0:
            parts.append(tr("[dim]Cost:[/dim] {cost}", cost=f"${self._total_cost:.4f}"))

        active_provider = self._active_provider_name()
        if active_provider == "servonaut":
            balance = self._current_balance()
            debit = getattr(self, "_last_debit_micros", None)
            if (
                balance is not None
                and isinstance(debit, int)
                and not isinstance(debit, bool)
                and debit >= 0
            ):
                debit_label = display_debit(
                    debit,
                    balance.currency,
                    getattr(self, "_last_debit_display", None),
                )
                if debit_label:
                    parts.insert(
                        0,
                        tr(
                            "[dim]Last turn debit:[/dim] [bold]{amount}[/bold]",
                            amount=escape_markup(debit_label),
                        ),
                    )

        msg_count = 0
        if self._session is not None:
            msg_count = len(self._session.messages)  # type: ignore[union-attr]
        parts.append(tr("[dim]Messages:[/dim] {total}", total=msg_count))

        # T7 acceptance \u2014 soft / hard cap badges via formatter helper.
        # Lazy import keeps the chat panel import cost low for users
        # who never authenticate.
        try:
            from servonaut.utils.formatting import format_soft_cap_badge
            badge = format_soft_cap_badge(
                self._last_soft_capped,
                self._last_hard_capped,
            )
            if badge:
                colour = "$text-error" if self._last_hard_capped else "$text-warning"
                parts.append(f"[{colour}]{escape_markup(badge)}[/{colour}]")
        except Exception:  # pragma: no cover \u2014 defensive
            pass

        # Bring-your-own providers run chat tools too, without per-call
        # prompts, limited by the chat guard level — say which level.
        if active_provider and active_provider != "servonaut":
            parts.append(self._byo_tools_note())

        stats_widget.update("  \u2502  ".join(parts))
        # Update the quota footer + provider indicator in lockstep so a
        # call from the streaming consumer doesn't leave them out of sync.
        self._update_quota_footer()
        self._update_provider_indicator()

    def _clear_last_turn_debit(self) -> None:
        """Remove panel-local debit display state for a replaced turn."""
        self._last_debit_micros = None
        self._last_debit_display = None


    def _byo_tools_note(self) -> str:
        """Stats-bar note on the tools a bring-your-own provider chat can run."""
        chat_service = self._get_chat_service()
        level = getattr(chat_service, "tool_guard_level", None)
        if not isinstance(level, str) or not level:
            return tr("[dim italic]Tools off[/dim italic]")
        label = _TOOL_GUARD_LABELS.get(level, level)
        return tr("[dim]Tools:[/dim] {level}", level=escape_markup(label))

    # ------------------------------------------------------------------
    # Wave-3 helpers — provider selection, quota, banners, T10 watcher
    # ------------------------------------------------------------------

    def _active_provider_name(self) -> str:
        """Resolve the provider name we should route the current turn through.

        Order:
          1. Session-only override (T10 fallback prompt result).
          2. :class:`ProviderPreferenceResolver` decision.
          3. Config-file preference / fallthrough.
          4. ``"servonaut"`` if entitled, else ``""``.
        """
        if self._session_provider_override:
            return self._session_provider_override

        resolver = getattr(self.app, "provider_preference_resolver", None)
        if resolver is not None:
            try:
                decision = resolver.resolve()
                return decision.active_provider or ""
            except Exception:
                logger.debug("provider_preference_resolver.resolve() failed", exc_info=True)

        # Fallback: read config + auth directly.
        try:
            cfg = self.app.config_manager.get().ai_provider
            preference = getattr(cfg, "provider_preference", None) or ""
            if preference:
                return preference
            auth = getattr(self.app, "auth_service", None)
            if auth and auth.is_authenticated and auth.has_feature("premium_ai"):
                return "servonaut"
            return cfg.provider or ""
        except Exception:
            return ""

    def _current_quota(self) -> Optional[Any]:
        """Read the cached :class:`AIQuota`, returning ``None`` for free users."""
        auth = getattr(self.app, "auth_service", None)
        if auth is None or not auth.is_authenticated:
            return None
        token = getattr(auth, "_token", None)
        ents = getattr(token, "entitlements", None) if token is not None else None
        if not isinstance(ents, dict):
            return None
        try:
            from servonaut.services.ai_quota import AIQuota
            return AIQuota.from_dict(ents.get("quota"))
        except Exception:
            return None

    def _current_balance(self) -> Optional[Any]:
        """Return the optional hosted balance without touching BYOK state."""
        auth = getattr(self.app, "auth_service", None)
        token = getattr(auth, "_token", None) if auth is not None else None
        ents = getattr(token, "entitlements", None) if token is not None else None
        if not isinstance(ents, dict):
            return None
        try:
            from servonaut.services.ai_balance import AIHostedBalance

            return AIHostedBalance.from_dict(ents.get("balance"))
        except Exception:
            return None

    def _update_quota_footer(self) -> None:
        """Render the quota footer if the active provider is Servonaut."""
        try:
            footer = self.query_one("#chat-quota-footer", Static)
        except Exception:
            return

        if self._active_provider_name() != "servonaut":
            footer.add_class("hidden")
            return

        balance = self._current_balance()
        if balance is not None:
            remaining = balance.human_display("remaining")
            if not remaining:
                footer.update(tr("[dim]Balance:[/dim] unavailable — refresh to retry"))
                footer.remove_class("hidden")
                return
            parts = []
            member_limit = _member_limit(balance)
            if member_limit:
                parts.append(tr(
                    "[dim]Your limit:[/dim] [bold]{limit}[/bold]",
                    limit=escape_markup(member_limit),
                ))
            if balance.payer_is_team:
                pool = tr(
                    "[dim]Team balance:[/dim] [bold]{amount}[/bold]",
                    amount=escape_markup(remaining),
                )
            else:
                pool = tr(
                    "[dim]Balance:[/dim] [bold]{amount}[/bold]",
                    amount=escape_markup(remaining),
                )
            parts.append(pool)
            if balance.state:
                parts.append(f"[dim]{_BALANCE_STATES[balance.state]}[/dim]")
            if balance.approx_requests_remaining is not None:
                parts.append(trn(
                    "[dim]≈ {count} request left[/dim]",
                    "[dim]≈ {count} requests left[/dim]",
                    count=balance.approx_requests_remaining,
                ))
            footer.update("  │  ".join(parts))
            footer.remove_class("hidden")
            return

        quota = self._current_quota()
        if quota is None:
            # Subscribed but no quota seen yet — hide rather than render
            # zeroes.
            footer.add_class("hidden")
            return

        try:
            from servonaut.utils.formatting import format_tokens_remaining
            tokens_label = format_tokens_remaining(
                quota.tokens_used, quota.tokens_limit, quota.tokens_topup_remaining,
            )
            resets = _reset_text(quota.resets_at)
        except Exception:
            footer.add_class("hidden")
            return

        parts = [tr("[dim]Quota:[/dim] [bold]{quota}[/bold]", quota=escape_markup(tokens_label))]
        if resets:
            parts.append(f"[dim]{escape_markup(resets)}[/dim]")
        footer.update("  │  ".join(parts))
        footer.remove_class("hidden")

    def _update_provider_indicator(self) -> None:
        """Update the single-character provider indicator button label."""
        try:
            btn = self.query_one("#btn-chat-provider", Button)
        except Exception:
            return
        active = self._active_provider_name()
        btn.label = _PROVIDER_INDICATORS.get(active, _PROVIDER_INDICATOR_DEFAULT)

    def _set_banner(self, markup: str) -> None:
        """Show *markup* in the chat-banner Static; empty string hides it."""
        try:
            banner = self.query_one("#chat-banner", Static)
        except Exception:
            return
        if not markup:
            banner.add_class("hidden")
            banner.update("")
            return
        banner.update(markup)
        banner.remove_class("hidden")

    def _check_provider_decision_events(self) -> None:
        """Render banners and push first-run / empty-state modals as needed.

        B1/B2 — this method now owns the full set of UI reactions to a
        :class:`ProviderDecision`:

        - Banners (paying-twice, capability) via :meth:`_set_banner`.
        - First-run modal (one-shot per session) via :meth:`push_screen`.
        - Empty-state modal (one-shot per session) via :meth:`push_screen`.
        - Pinned-error state — banner + disabled input until resolved.

        ``screens/ai_analysis.py`` previously claimed ownership of the
        first-run / empty-state modals but never actually pushed them.
        Centralising here keeps modal lifetime single-sourced.
        """
        resolver = getattr(self.app, "provider_preference_resolver", None)
        if resolver is None:
            return
        try:
            decision = resolver.resolve()
        except Exception:
            return

        from servonaut.services.ai_provider_preference import (
            ProviderPreferenceEvent,
        )

        # Pinned-error state is recomputed on every check — we clear it
        # the moment the resolver picks a healthy provider.
        pinned_now = ProviderPreferenceEvent.PINNED_ERROR_NO_PROVIDER in decision.events
        if pinned_now != self._pinned_error_active:
            self._pinned_error_active = pinned_now
            self._apply_pinned_error_state(pinned_now)

        for event in decision.events:
            if event == ProviderPreferenceEvent.SHOW_PAYING_TWICE_BANNER:
                self._set_banner(tr(
                    "[$text-warning]You're subscribed to Servonaut AI but using your own key — "
                    "you may be paying twice.[/$text-warning]"
                ))
            elif event == ProviderPreferenceEvent.SHOW_CAPABILITY_BANNER:
                self._set_banner(tr(
                    "[$text-accent]Servonaut AI unlocks deploy / provision / scan + "
                    "account-level reads (billing, ban status) the local "
                    "chat doesn't touch — try a chat?[/$text-accent]"
                ))
            elif event == ProviderPreferenceEvent.SHOW_FIRST_RUN_MODAL:
                # B2 — push the first-run choice modal exactly once per
                # session. Stomping the user's input by re-pushing on
                # every render would be hostile.
                if not self._first_run_modal_shown:
                    self._first_run_modal_shown = True
                    self._push_first_run_modal()
            elif event == ProviderPreferenceEvent.SHOW_EMPTY_STATE:
                # B2 — empty-state onboarding modal. Same one-shot rule.
                if not self._empty_state_modal_shown:
                    self._empty_state_modal_shown = True
                    self._push_empty_state_modal()

    def _apply_pinned_error_state(self, active: bool) -> None:
        """Toggle the pinned-error banner + disable the input row."""
        try:
            banner = self.query_one("#chat-pinned-error-banner", Horizontal)
            chat_input = self.query_one("#chat-input", TextArea)
            send_btn = self.query_one("#btn-chat-send", Button)
            mic_btn = self.query_one("#btn-chat-mic", Button)
        except Exception:
            return
        if active:
            banner.remove_class("hidden")
            chat_input.disabled = True
            send_btn.disabled = True
            mic_btn.disabled = True
        else:
            banner.add_class("hidden")
            chat_input.disabled = False
            send_btn.disabled = False
            # Re-enabling mid-transcription is cosmetic only: the toggle
            # itself refuses while the decoder is running, and the worker
            # repaints the button when it finishes. An install with no
            # usable microphone stays greyed out, though.
            mic_btn.disabled = self._mic_unavailable

    def _push_first_run_modal(self) -> None:
        """B2 — push :class:`AIProviderFirstRunModal` once per session."""
        from servonaut.screens.ai_picker_modal import AIProviderFirstRunModal

        resolver = getattr(self.app, "provider_preference_resolver", None)
        if resolver is None:
            return

        # The user's actual selected provider is the source of truth for the
        # "Currently configured: [...]" line. The resolver's
        # is_provider_configured() answers "is some non-servonaut config
        # present" but cannot distinguish providers that share the single
        # `api_key` field — iterating it would pick OpenAI whenever any
        # api_key is set, even when the user is on Anthropic / Gemini /
        # Ollama. Read `cfg.provider` instead.
        existing = ""
        base_url = ""
        try:
            cfg = self.app.config_manager.get().ai_provider
            selected = (cfg.provider or "").strip().lower()
            if selected and selected != "servonaut":
                existing = selected
                base_url = getattr(cfg, "base_url", "") or ""
            else:
                # Fallback: selected provider is empty/servonaut but the
                # resolver detected a non-servonaut config (Ollama base_url
                # only, perhaps). Walk the rules to find which one matches
                # so we still render *something* sensible.
                for name in ("ollama", "openai", "anthropic", "gemini"):
                    if resolver.is_provider_configured(name):
                        existing = name
                        base_url = getattr(cfg, "base_url", "") or ""
                        break
        except Exception:
            pass

        def _on_choice(choice: Optional[str]) -> None:
            if not choice:
                return
            try:
                resolver.commit_first_run_choice(choice)  # type: ignore[arg-type]
                self.app.notify(
                    tr("Provider preference set to {provider}.", provider=choice),
                    severity="information",
                    markup=False,
                )
                self._check_provider_decision_events()
                self._update_provider_indicator()
                self._update_quota_footer()
            except Exception:
                logger.exception("commit_first_run_choice failed")

        try:
            self.app.push_screen(
                AIProviderFirstRunModal(existing or "ollama", base_url=base_url),
                _on_choice,
            )
        except Exception:
            logger.exception("Failed to push AIProviderFirstRunModal")

    def _open_ai_provider_settings(self) -> None:
        """Show Settings on the AI Provider category.

        Navigation goes through the app, as it does for the sidebar, so this
        widget does not import the settings screen itself.
        """
        self.app.open_settings_screen(_AI_PROVIDER_SETTINGS_PANEL)

    def _push_empty_state_modal(self) -> None:
        """B2 — push :class:`AIEmptyStateModal` once per session."""
        from servonaut.screens.ai_picker_modal import AIEmptyStateModal

        def _on_choice(choice: Optional[str]) -> None:
            if not choice:
                return
            if choice == "subscribe":
                try:
                    webbrowser.open(PRICING_URL)
                except Exception:  # noqa: BLE001
                    pass
            elif choice in ("add_api_key", "ollama"):
                self._open_ai_provider_settings()

        try:
            self.app.push_screen(AIEmptyStateModal(), _on_choice)
        except Exception:
            logger.exception("Failed to push AIEmptyStateModal")

    # ------------------------------------------------------------------
    # T10 upstream-unavailable watcher
    # ------------------------------------------------------------------

    def _record_upstream_failure(self) -> None:
        """Append the current monotonic timestamp; prune stale entries."""
        now = time.monotonic()
        self._upstream_failures.append(now)
        cutoff = now - _UPSTREAM_FAILURE_WINDOW_S
        self._upstream_failures = [
            t for t in self._upstream_failures if t >= cutoff
        ]

    def _maybe_offer_fallback(self) -> None:
        """Inspect the failure list; auto-fallback or push the prompt modal.

        Plan §T10 invariant: only on the *second* upstream_unavailable
        within 60s do we even consider acting. First failure: silent.
        """
        if len(self._upstream_failures) < 2:
            return

        # Local fallback configured? Auto-switch session-only.
        try:
            cfg = self.app.config_manager.get().ai_provider
            local_fallback = getattr(cfg, "local_fallback_provider", None) or ""
        except Exception:
            local_fallback = ""

        resolver = getattr(self.app, "provider_preference_resolver", None)

        if local_fallback and resolver is not None:
            try:
                if resolver.is_provider_configured(local_fallback):
                    self._session_provider_override = local_fallback
                    self.app.notify(
                        tr(
                            "Servonaut AI is unavailable — falling back to "
                            "{provider} for this session.",
                            provider=local_fallback,
                        ),
                        severity="warning",
                    )
                    self._update_provider_indicator()
                    self._update_stats()
                    return
            except Exception:
                pass

        # Otherwise, prompt — only if at least one non-Servonaut
        # provider is configured.
        if resolver is None:
            return
        try:
            if not resolver.has_any_non_servonaut_configured():
                return
            available = [
                name for name in ("ollama", "openai", "anthropic", "gemini")
                if resolver.is_provider_configured(name)
            ]
        except Exception:
            return

        from servonaut.screens.ai_fallback_prompt_modal import (
            AIFallbackPromptModal,
        )

        def _on_choice(choice: Optional[str]) -> None:
            if not choice:
                return
            self._session_provider_override = choice
            self.app.notify(
                tr("Using {provider} for this session.", provider=choice),
                severity="information",
            )
            self._update_provider_indicator()
            self._update_stats()

        try:
            self.app.push_screen(
                AIFallbackPromptModal(
                    available,
                    reason=tr(
                        "Servonaut AI unavailable twice in {seconds}s.",
                        seconds=int(_UPSTREAM_FAILURE_WINDOW_S),
                    ),
                ),
                _on_choice,
            )
        except Exception:
            logger.exception("Failed to push AIFallbackPromptModal")

    # ------------------------------------------------------------------
    # Session management
    # ------------------------------------------------------------------

    def _get_chat_service(self) -> Optional[Any]:
        """Get the chat service, returning None if unavailable."""
        try:
            svc = self.app.chat_service  # type: ignore[attr-defined]
        except AttributeError:
            return None
        return svc

    def _start_or_resume_session(self) -> None:
        """Load the most recent session or create a fresh one.

        Demo mode always starts FRESH: stored conversations were captured
        with real data and would render it verbatim — resuming one on a
        recorded screen defeats the redaction guarantee.
        """
        chat_service = self._get_chat_service()
        if chat_service is None:
            return

        if not getattr(self.app, "demo_mode", False):
            sessions = chat_service.list_sessions()
            if sessions:
                self._session = chat_service.load_session(sessions[0]["id"])
        if self._session is None:
            self._session = chat_service.create_session()

        self._refresh_messages()

    def _refresh_messages(self) -> None:
        """Rebuild the message display from the current session."""
        container = self.query_one("#chat-messages", VerticalScroll)
        container.remove_children()

        if self._session is None:
            return

        messages = self._session.messages  # type: ignore[union-attr]
        if not messages:
            self._show_welcome()
            self._update_stats()
            return

        for msg in messages:
            # Message text is never parsed as markup: a model (or a session
            # imported from the server) can send brackets that Textual would
            # read as tags or actions. Redaction is display-only; the
            # on-disk session stays raw.
            if msg.role == "tool":
                container.mount(self._stored_tool_row_widget(msg.content or ""))
                continue
            shown = self._redacted(msg.content or "")
            if msg.role == "user":
                widget = Static(
                    Content.assemble(
                        Content.styled(trc("chat message author", "You"), "bold"),
                        "\n", literal(shown),
                    ),
                    classes="chat-message-user",
                )
            else:
                widget = Static(
                    Content.assemble(
                        _BOT_MARKER_CONTENT, " ", Content.styled("Servonaut", "bold"),  # not-ui: product name
                        "\n", literal(shown),
                    ),
                    classes="chat-message-assistant",
                )
            container.mount(widget)

        self.call_after_refresh(self._scroll_to_bottom)
        self._update_stats()

    def _redacted(self, text: str) -> str:
        """*text* as demo mode shows it; unchanged outside demo mode.

        The fleet's real names, hosts and ids become their stand-ins as well
        as addresses, accounts and secrets: a server's name has no shape the
        stream rules alone would recognise.
        """
        redaction = getattr(self.app, "redaction_service", None)
        if not getattr(self.app, "demo_mode", False) or redaction is None:
            return text
        shown = display_text(self.app, text)
        if shown != text:
            return shown
        scrubbed = redaction.scrub_stream(text)
        return scrubbed if isinstance(scrubbed, str) else text

    def _stored_tool_row_content(self, stored: str) -> Content:
        """Content for a saved ``role="tool"`` row.

        New rows hold the plain fields of the row as JSON. Rows saved by
        earlier versions hold markup text; only its text is kept (no style
        and no action survives), and text that is not valid markup is shown
        as stored, so an old session opens and reads as it always did.
        """
        try:
            row = json.loads(stored)
        except (ValueError, RecursionError):
            row = None
        if isinstance(row, dict) and row.get("kind") == "result":
            return self._tool_result_content(
                str(row.get("tool_call_id", "")),
                str(row.get("status", "ok")),
                self._redacted(str(row.get("body", ""))),
                tool=str(row.get("tool", "")),
                allowed_for_chat=row.get("allowed_for_chat") is True,
            )
        if isinstance(row, dict) and row.get("kind") == "skipped":
            return self._tool_skipped_content(
                str(row.get("tool", "")), self._redacted(str(row.get("reason", ""))),
            )
        try:
            stored = Content.from_markup(stored).plain
        except (MarkupError, RecursionError):
            pass
        return literal(self._redacted(stored))

    def _stored_tool_row_widget(self, stored: str) -> Widget:
        """The chat row for a saved ``role="tool"`` message.

        A saved tool result is drawn like a live one (folded when long);
        skipped tools and rows saved by earlier versions are one line of text.
        """
        try:
            row = json.loads(stored)
        except (ValueError, RecursionError):
            row = None
        if isinstance(row, dict) and row.get("kind") == "result":
            return tool_result_widget(
                str(row.get("tool", "")),
                str(row.get("tool_call_id", "")),
                str(row.get("status", "ok")),
                self._redacted(str(row.get("body", ""))),
                allowed_for_chat=row.get("allowed_for_chat") is True,
            )
        return Static(self._stored_tool_row_content(stored), classes="chat-message-tool")

    @staticmethod
    def _tool_result_content(
        tool_id: str, status: str, body: str, *, tool: str = "", allowed_for_chat: bool = False,
    ) -> Content:
        """A tool result as one block of text: its header, then every line shown."""
        header = result_header(tool, tool_id, status, allowed_for_chat=allowed_for_chat)
        return result_content(header, shown_lines(body))

    @staticmethod
    def _tool_skipped_content(tool_name: str, reason: str) -> Content:
        return Content.assemble(
            Content.styled(tr("⊘ Skipped tool"), "$text-warning"),
            " ",
            literal(tool_name or "?", "bold"),
            " ",
            literal(f"— {reason or tr('tool unavailable')}", "dim"),
        )

    def _scroll_to_bottom(self) -> None:
        try:
            container = self.query_one("#chat-messages", VerticalScroll)
            container.scroll_end(animate=False)
            # Re-arm follow-tail: the user just acted (sent message,
            # opened a session, refreshed) so they're now at the
            # bottom intentionally.
            self._last_max_scroll_y = container.max_scroll_y
        except Exception:
            pass

    def _follow_tail(self) -> None:
        """Scroll to bottom ONLY if the user was at the previous bottom.

        Streaming tokens, tool results, and skipped-tool rows route
        through this so they keep the viewport pinned to the latest
        message — but only when the user hasn't scrolled up. If they
        have, we leave them alone so they can read earlier messages
        (including the start of the conversation) without being yanked
        back by every token delta.

        Why ``_last_max_scroll_y`` instead of comparing against the
        current ``max_scroll_y``: by the time this callback runs the
        new content has already extended ``max_scroll_y``, so a user
        who WAS at the bottom now looks "scrolled up" by the height of
        the new content. Comparing against the *previous* bottom (the
        one we recorded after the last update) gives us the user's
        intent at the moment the content arrived. Two-row tolerance
        absorbs sub-pixel layout drift.
        """
        try:
            container = self.query_one("#chat-messages", VerticalScroll)
        except Exception:
            return
        last_max = getattr(self, "_last_max_scroll_y", 0)
        if container.scroll_y >= last_max - 2:
            try:
                container.scroll_end(animate=False)
            except Exception:
                pass
        # Record the new bottom for the next call.
        try:
            self._last_max_scroll_y = container.max_scroll_y
        except Exception:
            pass

    @staticmethod
    def _thinking_content(text: str) -> Content:
        return Content.assemble(_BOT_MARKER_CONTENT, " ", literal(text, "dim italic"))  # not-ui: text style

    def _show_thinking(self, text: str = _DEFAULT_THINKING_TEXT) -> None:
        """Add an animated thinking indicator with customisable text.

        *text* may originate from a server-controlled status string (e.g.
        SSE token deltas accumulated mid-stream), so it is shown literally.
        """
        container = self.query_one("#chat-messages", VerticalScroll)
        widget = Static(
            self._thinking_content(text),
            id="chat-thinking",
            classes="chat-message-assistant chat-thinking",
        )
        container.mount(widget)
        self.call_after_refresh(self._scroll_to_bottom)

    def _update_thinking_status(self, text: str) -> None:
        """Update the thinking indicator text (called from worker thread).

        The primary streaming sink: every token delta flows through here,
        and the text is shown literally.
        """
        try:
            widget = self.query_one("#chat-thinking", Static)
            widget.update(self._thinking_content(text))
            # Streaming tokens grow the bubble; without this the viewport
            # stays anchored to the top and the user has to scroll down
            # to see what's being typed. ``_follow_tail`` only scrolls
            # if the user is already at the bottom — scrolling up to
            # re-read earlier turns is preserved.
            self.call_after_refresh(self._follow_tail)
        except Exception:
            pass

    def _hide_thinking(self) -> None:
        """Remove the thinking indicator."""
        try:
            self.query_one("#chat-thinking", Static).remove()
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Event handlers
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id == "btn-chat-new":
            self._new_chat()
        elif button_id == "btn-chat-history":
            self._toggle_history()
        elif button_id == "btn-chat-provider":
            self._toggle_provider_override()
        elif button_id == "btn-chat-mic":
            self._toggle_recording()
        elif button_id == "btn-chat-convo":
            self._toggle_conversation()
        elif button_id == "btn-chat-send":
            self._send()
        elif button_id in {"btn-chat-close", "btn-chat-end"}:
            if self.is_attached and self.screen is self.app.screen:
                end_chat = getattr(self.app, "action_end_chat", None)
                if callable(end_chat):
                    end_chat()
                else:
                    self.close_panel()
        elif button_id == "btn-chat-restore":
            self.restore_panel()
        elif button_id == "btn-pinned-resubscribe":
            # B1 — open pricing in the user's default browser.
            try:
                webbrowser.open(PRICING_URL)
            except Exception:  # noqa: BLE001
                self.app.notify(
                    tr("Open {url} to resubscribe.", url=PRICING_URL),
                    severity="warning",
                    markup=False,
                )
        elif button_id == "btn-pinned-add-provider":
            # Take the user straight to the provider settings.
            self._open_ai_provider_settings()
        elif button_id and button_id.startswith("btn-session-"):
            session_id = button_id.removeprefix("btn-session-")
            self._load_session(session_id)
        elif button_id and button_id.startswith("btn-del-session-"):
            session_id = button_id.removeprefix("btn-del-session-")
            self._delete_session(session_id)
        event.stop()

    def _toggle_provider_override(self) -> None:
        """Open a fallback prompt to override the active provider for this session.

        Reuses :class:`AIFallbackPromptModal` since it's already a
        provider-pick modal — semantically identical to the user-driven
        case (T10 explicitly says the override is session-scoped).
        """
        resolver = getattr(self.app, "provider_preference_resolver", None)
        if resolver is None:
            self.app.notify(
                tr("Provider switching not available."),
                severity="warning",
            )
            return
        try:
            available = [
                name for name in ("servonaut", "ollama", "openai", "anthropic", "gemini")
                if (
                    (name == "servonaut"
                     and self.app.auth_service.is_authenticated
                     and self.app.auth_service.has_feature("premium_ai"))
                    or resolver.is_provider_configured(name)
                )
            ]
        except Exception:
            available = []

        if not available:
            self.app.notify(tr("No providers configured."), severity="warning")
            return

        from servonaut.screens.ai_fallback_prompt_modal import (
            AIFallbackPromptModal,
        )

        def _on_choice(choice: Optional[str]) -> None:
            if not choice:
                return
            self._session_provider_override = choice
            self.app.notify(
                tr("Using {provider} for this session.", provider=choice),
                severity="information",
            )
            self._update_provider_indicator()
            self._update_stats()

        # Manual switcher — distinct copy from the T10 fallback prompt
        # so the user isn't told "Servonaut AI is unavailable" when they
        # clicked the provider button on a perfectly working chat.
        self.app.push_screen(
            AIFallbackPromptModal(
                available,
                title=tr("Switch AI provider"),
                body=tr(
                    "Pick the provider to use for this chat session. "
                    "This won't change your default — only the current chat."
                ),
                keep_label=tr("Cancel"),
            ),
            _on_choice,
        )

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        """Gate the priority Enter binding to the chat input.

        Returning False deactivates the binding so the key falls through
        to normal handling (e.g. activating a focused panel button).
        """
        if action == "press_button":
            # The mixin decides (button shown and enabled, panel on the active screen).
            return super().check_action(action, parameters)
        if action == "send_from_input":
            focused = self.app.focused
            return getattr(focused, "id", None) == "chat-input"
        if action == "convo_interrupt":
            # Escape belongs to the screens (closing modals, popping)
            # everywhere except the one moment a conversation reply is
            # playing — only then does the panel claim it.
            return (
                self._conversation_active
                and self._conversation_state == "speaking"
            )
        return True

    def action_send_from_input(self) -> None:
        """Send the current input (Enter while the chat input is focused)."""
        self._send()

    def action_toggle_mic(self) -> None:
        """Start or stop voice capture (ctrl+t anywhere in the panel)."""
        self._toggle_recording()

    def action_stop_speaking(self) -> None:
        """Silence the spoken reply (ctrl+o anywhere in the panel).

        Deliberately not gated by ``check_action``: the whole point of an
        interrupt key is that it works whenever speech is playing, whatever
        has focus. When nothing is being spoken it is a harmless no-op.
        """
        self._interrupt_speech()

    def action_toggle_conversation(self) -> None:
        """Start or stop the hands-free conversation loop."""
        self._toggle_conversation()

    def action_convo_interrupt(self) -> None:
        """Cut a conversation reply short (escape while it is speaking).

        ``check_action`` keeps this binding inert outside conversation
        SPEAKING, so escape retains its ordinary meaning everywhere else.
        """
        self._convo_call("interrupt")

    def _toggle_history(self) -> None:
        """Open the unified Previous Chats screen with Cloud + Local tabs.

        Routing is identical for every user — the screen itself decides
        which tab to start on. Hosted-AI subscribers see Cloud first
        (their hosted history); free / logged-out users land on Cloud
        (which renders an empty / sign-in nudge) and pick Local for
        local-only sessions. The previous behaviour where free users
        got the inline session list inside the chat panel is retired in
        favour of one consistent surface.
        """
        from servonaut.screens.ai_conversations_screen import AIConversationsScreen
        self.app.push_screen(AIConversationsScreen())

    def _populate_history(self) -> None:
        """Populate the history list with saved sessions."""
        chat_service = self._get_chat_service()
        if chat_service is None:
            return

        history_panel = self.query_one("#chat-history-list", VerticalScroll)
        history_panel.remove_children()

        sessions = chat_service.list_sessions()
        if not sessions:
            history_panel.mount(Static(tr("[dim]No saved chats[/dim]"), id="chat-history-empty"))
            return

        for s in sessions:
            # Demo mode replaces names first; then cut, then escape.
            title = display_text(self.app, s["title"])
            session_id = s["id"]
            is_current = self._session is not None and self._session.id == session_id
            marker = "[bold $text-accent]▸[/bold $text-accent] " if is_current else "  "

            # Parse date for display
            updated = s.get("updated_at", "")
            date_str = ""
            if updated:
                try:
                    from datetime import datetime
                    dt = datetime.fromisoformat(updated)
                    date_str = tr(
                        "{month} {day} {time}",
                        month=_MONTHS[dt.month - 1],
                        day=f"{dt:%d}",
                        time=f"{dt:%H:%M}",
                    )
                except (ValueError, TypeError):
                    pass

            row = Horizontal(classes="chat-history-item")
            load_btn = Button(
                f"{marker}{escape_markup(title[:30])}{'…' if len(title) > 30 else ''} [dim]{date_str}[/dim]",
                id=f"btn-session-{session_id}",
                classes="chat-history-btn",
            )
            del_btn = Button(
                "✕",
                id=f"btn-del-session-{session_id}",
                variant="error",
                classes="chat-history-del",
            )
            history_panel.mount(row)
            row.mount(load_btn)
            row.mount(del_btn)

    def _load_session(self, session_id: str) -> None:
        """Load a session by ID and switch to it."""
        chat_service = self._get_chat_service()
        if chat_service is None:
            return
        session = chat_service.load_session(session_id)
        if session is None:
            self.app.notify(tr("Session not found"), severity="error")
            return
        self._session = session
        # If the session is paired with a server-side conversation
        # (ChatSession.remote_conversation_id was stored on disk),
        # restore that pointer so subsequent Servonaut turns continue
        # appending to the same Cloud row instead of starting a new
        # one. Unpaired sessions (None) leave the next turn to create a
        # fresh Cloud thread on first send.
        self._remote_conversation_id = session.remote_conversation_id
        self._end_tool_allowances()
        self._total_tokens = 0
        self._total_cost = 0.0
        ChatPanel._clear_last_turn_debit(self)
        self._refresh_messages()
        self._update_stats()
        # Hide history panel after selection
        try:
            self.query_one("#chat-history-list", VerticalScroll).add_class("hidden")
        except Exception:
            # Inline history panel may not exist on every layout once we
            # route history through the unified screen.
            pass
        self._do_focus_input()

    def _delete_session(self, session_id: str) -> None:
        """Delete a session and refresh the history list."""
        chat_service = self._get_chat_service()
        if chat_service is None:
            return

        # If deleting the current session, create a new one
        is_current = self._session is not None and self._session.id == session_id
        chat_service.delete_session(session_id)

        if is_current:
            self._session = chat_service.create_session()
            self._remote_conversation_id = None
            self._end_tool_allowances()
            self._total_tokens = 0
            self._total_cost = 0.0
            ChatPanel._clear_last_turn_debit(self)
            self._refresh_messages()
            self._update_stats()

        # Refresh the history list
        self._populate_history()

    def _new_chat(self) -> None:
        """Create a new session and clear the display."""
        chat_service = self._get_chat_service()
        if chat_service is None:
            return
        self._session = chat_service.create_session()
        # Drop the previous server-side conversation pointer so the next
        # turn creates a fresh /account/ai/conversations row instead of
        # appending to the prior thread. Without this, "New chat" looks
        # local-only but the server keeps writing to the old thread.
        self._remote_conversation_id = None
        self._end_tool_allowances()
        self._total_tokens = 0
        self._total_cost = 0.0
        ChatPanel._clear_last_turn_debit(self)
        self._refresh_messages()
        self._update_stats()
        self.query_one("#chat-history-list", VerticalScroll).add_class("hidden")
        self._do_focus_input()

    # ------------------------------------------------------------------
    # Voice input
    # ------------------------------------------------------------------

    def _voice_config(self) -> Optional[Any]:
        """Read the voice settings, or None when they cannot be resolved."""
        try:
            return self.app.config_manager.get().voice
        except Exception:  # noqa: BLE001 — a panel outside the app has no config
            logger.debug("voice config unavailable", exc_info=True)
            return None

    def refresh_voice_affordance(self) -> None:
        """Re-evaluate the mic button after voice setup may have changed.

        Called by the Voice Input settings panel once an install, download
        or re-check completes, so a panel that was mounted while the
        feature was still unusable picks the change up instead of keeping
        a greyed-out button until the app restarts. The output service is
        reset too: it caches its no-output-device verdict just like the
        input service caches its probe, and a re-check that only revived
        the mic would leave spoken replies silently skipped.
        """
        for attr in ("voice_input_service", "voice_output_service"):
            service = getattr(self.app, attr, None)
            reset = getattr(service, "reset_availability", None)
            if callable(reset):
                reset()
        self._sync_mic_affordance()

    def _sync_mic_affordance(self) -> None:
        """Match the mic button to what this install can actually do.

        The entry point disappears when voice is switched off in the
        config, and greys out with the reason on its tooltip when the
        optional audio stack or a microphone is missing — otherwise it
        looks exactly like a working button and only tells the truth
        after the user has clicked it.

        Every path resets the button to its usable state first, so this is
        safe to re-run: setup completing has to be able to undo an earlier
        "unavailable" verdict, not just add to it.
        """
        try:
            mic_btn = self.query_one("#btn-chat-mic", Button)
        except Exception:  # noqa: BLE001 — nothing to style before compose
            return
        try:
            convo_btn = self.query_one("#btn-chat-convo", Button)
        except Exception:  # noqa: BLE001 — nothing to style before compose
            convo_btn = None

        self._mic_unavailable = False
        mic_btn.display = True
        mic_btn.disabled = False
        mic_btn.tooltip = tr("Voice input ({key})", key="ctrl+t")
        if convo_btn is not None:
            # The conversation button follows the mic's visibility (no
            # voice, no entry point) but is NOT greyed by the async
            # probes: pressing it runs the full readiness check and
            # names the first missing piece, which a disabled button
            # could never explain.
            convo_btn.display = True
            convo_btn.disabled = False
            convo_btn.tooltip = tr("Hands-free conversation ({key})", key=_CONVO_TOGGLE_KEY)
            if self._conversation_service() is None:
                convo_btn.disabled = True
                convo_btn.tooltip = tr("Conversation mode unavailable.")

        voice_config = self._voice_config()
        if voice_config is not None and not voice_config.enabled:
            mic_btn.display = False
            if convo_btn is not None:
                convo_btn.display = False
            return

        service = getattr(self.app, "voice_input_service", None)
        if service is None:
            self._mic_unavailable = True
            mic_btn.disabled = True
            mic_btn.tooltip = tr("Voice input unavailable.")
            return

        self.run_worker(
            self._probe_mic_availability(service),
            exclusive=False,
            name="voice_probe",
            group="voice",
        )

    async def _probe_mic_availability(self, service: Any) -> None:
        """Worker: resolve availability without stalling the mount.

        The first probe enumerates capture devices through the audio
        backend, which is not a call the event loop should wait on.

        Setup readiness is folded in here as well: the transcription
        backend fetches missing weights on demand, so a mic that looks
        live while the model is absent would turn the user's first
        dictation into a silent multi-minute download.
        """
        try:
            available = await asyncio.to_thread(service.is_available)
        except Exception:  # noqa: BLE001 — a broken probe must not break the panel
            logger.debug("voice availability probe failed", exc_info=True)
            return

        reason = ""
        if not available:
            reason = service.unavailable_reason() or tr("Voice input unavailable.")
        else:
            reason = await self._model_missing_reason()
            if not reason:
                return

        self._mic_unavailable = True
        try:
            mic_btn = self.query_one("#btn-chat-mic", Button)
        except Exception:  # noqa: BLE001 — the panel was closed mid-probe
            return
        mic_btn.disabled = True
        mic_btn.tooltip = reason

    async def _model_missing_reason(self) -> str:
        """Explain an absent speech model, or return "" when one is cached.

        Returns an empty string whenever the answer cannot be established
        (no setup service, probe error) so an inconclusive check never
        disables a mic that would have worked.
        """
        setup = getattr(self.app, "voice_setup_service", None)
        if setup is None:
            return ""
        try:
            readiness = await asyncio.to_thread(setup.probe)
        except Exception:  # noqa: BLE001 — never let a probe failure gate the mic
            logger.debug("voice readiness probe failed", exc_info=True)
            return ""
        # A model the engine fetches itself on first use makes the first
        # dictation slower, not impossible, so it does not gate the mic.
        if readiness.model_usable:
            return ""
        return tr(
            "The dictation model is not downloaded yet — "
            "download it in Settings > Voice input."
        )

    def _toggle_recording(self) -> None:
        """Start voice capture, or stop it and transcribe into the input box."""
        if self._collapsed:
            return
        voice_config = self._voice_config()
        if voice_config is not None and not voice_config.enabled:
            self.app.notify(
                tr("Voice input is switched off in settings."),
                severity="warning",
                markup=False,
            )
            return

        service = getattr(self.app, "voice_input_service", None)
        if service is None:
            self.app.notify(
                tr("Voice input unavailable."),
                severity="warning",
                markup=False,
            )
            return

        # The hands-free loop owns the capture stream; a push-to-talk
        # toggle poking the same service mid-session would tear down a
        # stream the loop believes it is reading.
        if self._conversation_active or self._conversation_starting:
            self.app.notify(
                tr(
                    "Conversation mode owns the microphone — {key} stops it first.",
                    key=_CONVO_TOGGLE_KEY,
                ),
                severity="warning",
                markup=False,
            )
            return

        # A second toggle while the model is decoding would stop a stream
        # that is already closed, and one while the device is still being
        # opened would race the start worker, so swallow both.
        if self._capture_pending or self._transcribing or self._starting:
            return

        # One service instance backs every mounted panel, so a panel can
        # be left painting REC over a capture that another panel took over
        # or cancelled. Stopping here would drain a buffer it never owned.
        if self._recording and not service.is_recording:
            self._set_mic_state(recording=False, transcribing=False)
            self.app.notify(
                tr("That recording was already stopped elsewhere."),
                severity="warning",
                markup=False,
            )
            return

        if self._recording:
            self._set_mic_state(recording=False, transcribing=True)
            self.run_worker(
                self._do_transcribe(service, generation=self._voice_generation),
                exclusive=False,
                name="voice_transcribe",
                # Dedicated group: the ``ai_chat`` group runs exclusive
                # workers that would cancel a capture mid-sentence.
                group="voice",
            )
            return

        # Recording during a streaming turn would drop the transcript into
        # a box the user has already sent from, so refuse rather than queue.
        if self._thinking:
            self.app.notify(
                tr("Wait for the current response to finish before recording."),
                severity="warning",
                markup=False,
            )
            return

        # Opening the capture device blocks until the audio backend hands
        # it over — long enough to freeze the TUI when another application
        # already holds the mic — so the start half runs off the event
        # loop exactly like the transcribe half does.
        self._starting = True
        self._set_mic_state(recording=False, transcribing=False)
        self.run_worker(
            self._do_start_recording(service, generation=self._voice_generation),
            exclusive=False,
            name="voice_start",
            group="voice",
        )

    async def _do_start_recording(
        self, service: Any, *, generation: int | None = None,
    ) -> None:
        """Worker: probe the device and open the stream off the event loop."""
        generation = self._voice_generation if generation is None else generation
        if not self._voice_is_current(generation):
            return
        self._capture_pending = True
        started = False
        try:
            if not await asyncio.to_thread(service.is_available):
                self.app.notify(
                    service.unavailable_reason() or tr("Voice input unavailable."),
                    severity="warning",
                    markup=False,
                )
            elif self._voice_is_current(generation):
                self._capture_partial_prefix()
                self._attach_partial_listener(service)

                def start_owned_capture() -> bool:
                    service.start_recording()
                    # The device thread outlives cancellation of this worker.
                    # Retire it here even if End or app exit skipped the await.
                    if not self._voice_is_current(generation):
                        service.cancel_recording()
                        return False
                    return True

                started = await asyncio.to_thread(start_owned_capture)
        except Exception as exc:  # noqa: BLE001 — a dead mic must not kill the panel
            logger.debug("voice start_recording failed", exc_info=True)
            self.app.notify(
                str(exc) or tr("Could not start recording."),
                severity="error",
                markup=False,
            )
        finally:
            # Every exit path, cancellation included: a button left
            # disabled would strand the user with no way back to an
            # idle mic.
            self._starting = False
            self._capture_pending = False
            self._set_mic_state(recording=started, transcribing=False)

    def _capture_partial_prefix(self) -> None:
        """Remember what was typed before a dictation started."""
        try:
            self._partial_prefix = self.query_one("#chat-input", TextArea).text.strip()
        except Exception:  # noqa: BLE001 — nothing typed if the box is not there
            self._partial_prefix = ""

    def _attach_partial_listener(self, service: Any) -> None:
        """Subscribe to partial transcripts when the engine emits them.

        Only the streaming engine does; the batch engine has nothing to
        report until it finishes, so this is a no-op there.
        """
        register = getattr(service, "set_partial_callback", None)
        if not callable(register):
            return
        # The decoder thread invokes this, so hop to the UI thread before
        # touching a widget.
        register(self._voice_callback(self._render_partial, self._voice_generation))

    def _post_partial(self, text: str) -> None:
        """Marshal a partial transcript from the decoder thread to the UI."""
        try:
            self.app.call_from_thread(self._render_partial, text)
        except Exception:  # noqa: BLE001 — app gone, or panel unmounted mid-decode
            logger.debug("Could not deliver a partial transcript", exc_info=True)

    def _render_partial(self, text: str) -> None:
        """Show in-progress dictation in the input box.

        The partial replaces the previous partial rather than appending, so
        the box tracks what has been said instead of accumulating every
        intermediate hypothesis. Anything the user had typed before starting
        is preserved as a prefix.
        """
        if not self._recording:
            return
        try:
            inp = self.query_one("#chat-input", TextArea)
        except Exception:  # noqa: BLE001 — panel closed mid-dictation
            return
        if getattr(self.app, "demo_mode", False):
            redactor = getattr(self.app, "redaction_service", None)
            if redactor is not None:
                text = redactor.scrub_stream(text)
        prefix = self._partial_prefix
        combined = f"{prefix} {text}".strip() if prefix else text
        inp.load_text(combined)
        # Keep the caret at the end so the newest words stay in view.
        try:
            inp.move_cursor(inp.document.end)
        except Exception:  # noqa: BLE001 — cursor API is best-effort here
            pass

    async def _do_transcribe(
        self, service: Any, *, generation: int | None = None,
    ) -> None:
        """Worker: transcribe the captured audio and append it to the input.

        ``stop_and_transcribe`` loads a local model and decodes audio;
        awaiting it inline would freeze every widget in the TUI, so it
        runs on a worker thread.
        """
        generation = self._voice_generation if generation is None else generation
        if not self._voice_is_current(generation):
            return
        self._capture_pending = True
        try:
            transcript = await asyncio.to_thread(
                service.stop_and_transcribe,
                self._voice_prompt_hint(),
            )
        except Exception as exc:  # noqa: BLE001 — surface the engine error, stay alive
            logger.debug("voice transcription failed", exc_info=True)
            self.app.notify(
                str(exc) or tr("Transcription failed."),
                severity="error",
                markup=False,
            )
            return
        finally:
            # Every exit path, cancellation included, leaves the mic idle —
            # a stuck "STOP" button would strand the user.
            self._capture_pending = False
            self._set_mic_state(recording=False, transcribing=False)

        if not self._voice_is_current(generation):
            return

        # The cap drops the tail of a long dictation, which is the part a
        # user scanning a small input box is least likely to notice.
        if getattr(service, "hit_recording_cap", False):
            voice_config = self._voice_config()
            seconds = getattr(voice_config, "max_recording_seconds", None)
            if seconds:
                capped = tr(
                    "Recording hit the {seconds}s limit — only the audio up to "
                    "that point was transcribed.",
                    seconds=seconds,
                )
            else:
                capped = tr(
                    "Recording hit the recording limit — only the audio up to "
                    "that point was transcribed."
                )
            self.app.notify(
                capped,
                severity="warning",
                markup=False,
            )

        transcript = transcript.strip()
        if not transcript:
            self.app.notify(
                tr("No speech detected."),
                severity="warning",
                markup=False,
            )
            return
        if getattr(service, "supports_streaming", False):
            # The box already shows this dictation from the partials, so
            # appending would duplicate every word.
            self._replace_dictation(transcript)
        else:
            self._append_to_input(transcript)
        self._maybe_auto_submit()

    def _replace_dictation(self, transcript: str) -> None:
        """Swap the live partial for the finished transcript."""
        try:
            inp = self.query_one("#chat-input", TextArea)
        except Exception:  # noqa: BLE001 — panel closed mid-dictation
            return
        if getattr(self.app, "demo_mode", False):
            redactor = getattr(self.app, "redaction_service", None)
            if redactor is not None:
                transcript = redactor.scrub_stream(transcript)
        prefix = self._partial_prefix
        inp.load_text(f"{prefix} {transcript}".strip() if prefix else transcript)
        self._partial_prefix = ""

    def _maybe_auto_submit(self) -> None:
        """Send the dictated text when the user has opted into auto-submit.

        Deliberately routed through the same :meth:`_send` the Enter key
        uses, so an auto-submitted turn is indistinguishable downstream.
        Skipped while a reply is streaming — the transcript stays in the box
        rather than being dropped or queued.
        """
        voice_config = self._voice_config()
        if voice_config is None or not getattr(voice_config, "auto_submit", False):
            return
        if self._thinking:
            self.app.notify(
                tr("Dictation saved to the input box — a reply is still streaming."),
                severity="warning",
                markup=False,
            )
            return
        self._send()

    def _set_mic_state(self, *, recording: bool, transcribing: bool) -> None:
        """Store the voice flags and repaint the mic button + stats bar."""
        self._recording = recording
        self._transcribing = transcribing
        # The spinner has to start and stop with the transcribing flag, not
        # with any one call site: several paths (success, error, cancel)
        # clear the flag and every one of them must leave the timer stopped.
        if transcribing:
            self._start_spinner()
        else:
            self._stop_spinner()
        try:
            mic_btn = self.query_one("#btn-chat-mic", Button)
        except Exception:
            self._update_stats()
            return
        mic_btn.label = self._mic_label()
        mic_btn.disabled = transcribing or self._starting or self._capture_pending
        if recording:
            mic_btn.add_class("recording")
        else:
            mic_btn.remove_class("recording")
        self._update_stats()

    def _mic_label(self) -> str:
        """The glyph the mic button should currently show."""
        if self._transcribing:
            return _SPINNER_FRAMES[self._spinner_frame % len(_SPINNER_FRAMES)]
        return _MIC_RECORDING if self._recording else _MIC_IDLE

    def _start_spinner(self) -> None:
        """Begin animating the transcription spinner, if not already running."""
        if self._spinner_timer is not None:
            return
        self._spinner_frame = 0
        try:
            self._spinner_timer = self.set_interval(
                _SPINNER_INTERVAL, self._advance_spinner
            )
        except Exception:  # noqa: BLE001 — no running app (unit tests / teardown)
            self._spinner_timer = None

    def _stop_spinner(self) -> None:
        """Stop the spinner timer. Safe to call when it is not running."""
        timer, self._spinner_timer = self._spinner_timer, None
        if timer is None:
            return
        try:
            timer.stop()
        except Exception:  # noqa: BLE001 — already torn down
            logger.debug("Spinner timer stop failed", exc_info=True)

    def _advance_spinner(self) -> None:
        """Advance one spinner frame on the button and the stats bar."""
        self._spinner_frame += 1
        try:
            self.query_one("#btn-chat-mic", Button).label = self._mic_label()
        except Exception:  # noqa: BLE001 — the panel closed mid-transcription
            self._stop_spinner()
            return
        self._update_stats()

    def _append_to_input(self, transcript: str) -> None:
        """Append a transcript to the input box — never send it.

        Speech recognition is not reliable enough to dispatch a turn
        unreviewed, so the text always lands in the box for the user to
        edit and send.
        """
        try:
            inp = self.query_one("#chat-input", TextArea)
        except Exception:
            return
        # Demo mode redacts every on-screen surface, and a transcript is
        # on-screen content — an address spoken aloud must not survive
        # into a recording.
        if getattr(self.app, "demo_mode", False):
            redactor = getattr(self.app, "redaction_service", None)
            if redactor is not None:
                transcript = redactor.scrub_stream(transcript)
        existing = inp.text
        if existing.strip():
            inp.load_text(f"{existing.rstrip()} {transcript}")
        else:
            inp.load_text(transcript)
        inp.move_cursor(inp.document.end)
        self._do_focus_input()

    def _voice_prompt_hint(self) -> str:
        """Build a vocabulary hint from the fleet's server names.

        Instance names are proper nouns no general speech model has seen;
        passing them as leading context is what keeps ``web-1`` from being
        transcribed as ``web one``. The panel can be mounted before the
        instance list loads, so an empty fleet is normal.
        """
        hint = ""
        for inst in (getattr(self.app, "instances", []) or []):
            name = inst.get("name") or inst.get("id")
            if not name:
                continue
            candidate = f"{hint}, {name}" if hint else str(name)
            # Truncate on a whole-name boundary — a half-written hostname
            # biases the model toward a word that does not exist.
            if len(candidate) > _VOICE_PROMPT_MAX_CHARS:
                break
            hint = candidate
        return hint

    # ------------------------------------------------------------------
    # Spoken replies (voice output)
    # ------------------------------------------------------------------

    def _voice_output_service(self) -> Optional[Any]:
        """The spoken-reply service, or None when it cannot be resolved."""
        try:
            return getattr(self.app, "voice_output_service", None)
        except Exception:  # noqa: BLE001 — no active app during teardown/tests
            return None

    def _speak_last_reply(self) -> bool:
        """Hand the newest session message to the speaker, if it qualifies.

        The generic provider path never holds the reply string itself —
        ``chat_service.send_message`` appends it to the session — so the
        last message IS the reply. Anything that is not an assistant
        message (or is the error placeholder, filtered downstream) stays
        silent.

        Returns:
            True when a speak worker was dispatched (the conversation
            loop then waits for playback), False when nothing will play.
        """
        session = getattr(self, "_session", None)
        messages = getattr(session, "messages", None) or []
        if not messages:
            return False
        last = messages[-1]
        if getattr(last, "role", "") != "assistant":
            return False
        return self._maybe_speak_reply(getattr(last, "content", "") or "")

    def _maybe_speak_reply(self, text: str) -> bool:
        """Speak *text* aloud when spoken replies are switched on.

        All the text-level decisions live in :func:`resolve_spoken_reply`
        (pure); this method only wires the outcome to the service. The
        previous utterance is stopped first — replies must not overlap —
        and playback runs in its own ``voice_speak`` worker group so that
        neither a live capture (``voice``) nor the streaming consumer
        (``ai_chat``) is ever cancelled by speech starting or stopping.

        Returns:
            True when a speak worker was dispatched — the conversation
            loop uses this to decide whether the reply owns a SPEAKING
            phase or listening should resume immediately.
        """
        if self._collapsed or self._turn_muted:
            return False
        voice_config = self._voice_config()
        spoken = resolve_spoken_reply(
            text,
            tts_enabled=bool(getattr(voice_config, "tts_enabled", False)),
            demo_mode=bool(getattr(self.app, "demo_mode", False)),
            scrub=getattr(
                getattr(self.app, "redaction_service", None),
                "scrub_stream",
                None,
            ),
        )
        if not spoken:
            return False
        service = self._voice_output_service()
        if service is None:
            return False
        try:
            # A reply that starts speaking while the previous one is still
            # going must supersede it, not queue behind it.
            service.stop()
        except Exception:  # noqa: BLE001 — stop() is documented never to raise
            logger.debug("voice output stop failed", exc_info=True)
        # Pin the cancellation token now, synchronously on the event loop:
        # the worker below reaches service.speak() via thread hops, and a
        # stop() (ctrl+o, a superseding reply, unmount) landing in that
        # window must retire this utterance rather than race it into the
        # queue and play after the stop that should have silenced it.
        epoch_fn = getattr(service, "current_epoch", None)
        epoch = epoch_fn() if callable(epoch_fn) else None
        self.run_worker(
            self._do_speak(service, spoken, epoch=epoch, generation=self._voice_generation),
            exclusive=True,
            name="voice_speak",
            group="voice_speak",
        )
        return True

    async def _do_speak(
        self, service: Any, text: str, epoch: Optional[int] = None,
        *, generation: int | None = None,
    ) -> None:
        """Worker: synthesise and play one reply off the event loop.

        An unavailable service (deps not installed, model missing, no
        output device) is a quiet skip rather than a toast: the readiness
        story lives in Settings > Voice input, and repeating it on every
        reply would nag. Actual synthesis/playback failures do notify.
        """
        generation = self._voice_generation if generation is None else generation
        if not self._voice_is_current(generation):
            return
        self._speak_seq += 1
        seq = self._speak_seq
        try:
            available = await asyncio.to_thread(service.is_available)
        except Exception:  # noqa: BLE001 — a broken probe must not break the panel
            logger.debug("voice output availability probe failed", exc_info=True)
            # The conversation loop was promised a SPEAKING phase; with
            # nothing to play it must resume listening, not hang THINKING.
            self._notify_convo_reply_done(False)
            return
        if not self._voice_is_current(generation):
            return
        if not available:
            logger.debug(
                "spoken reply skipped: %s",
                service.unavailable_reason() or "voice output unavailable",
            )
            self._notify_convo_reply_done(False)
            return

        # Bridge the conversation loop into SPEAKING before the first
        # audio plays, inside this coroutine so the ordering against
        # speaking_finished below is structural, not a worker race. The
        # hop through a thread keeps the service's callbacks off the UI
        # thread, where the marshalling helpers expect them.
        convo = self._conversation_service() if self._conversation_active else None
        if convo is not None:
            try:
                await asyncio.to_thread(convo.speaking_started)
            except Exception:  # noqa: BLE001 — a state hiccup must not silence the reply
                logger.debug("conversation speaking_started failed", exc_info=True)

        if not self._voice_is_current(generation):
            return
        self._set_speaking(True)
        try:
            if epoch is None:
                await asyncio.to_thread(service.speak, text)
            else:
                await asyncio.to_thread(service.speak, text, epoch=epoch)
        except Exception as exc:  # noqa: BLE001 — surface the failure, stay alive
            logger.debug("spoken reply failed", exc_info=True)
            self.app.notify(
                tr("Spoken reply failed: {error}", error=exc),
                severity="warning",
                markup=False,
            )
        finally:
            # Only the newest worker owns the indicator: a superseded
            # utterance winding down must not wipe the flag its
            # replacement just set.
            if seq == self._speak_seq:
                self._set_speaking(False)
                if self._conversation_active:
                    # Playback drained (or was cut short): the loop
                    # resumes listening. Dispatched, not awaited — this
                    # finally may be running under a cancellation.
                    self._convo_call("speaking_finished")

    def _set_speaking(self, speaking: bool) -> None:
        """Store the speaking flag and repaint the stats-bar indicator."""
        self._speaking = speaking
        self._update_stats()

    def _interrupt_speech(self) -> None:
        """Stop spoken-reply playback promptly. Never raises.

        Called from the ctrl+o binding, from a new send superseding the
        reply being read, and from unmount teardown — all places where a
        speech failure must not become a panel failure.
        """
        service = self._voice_output_service()
        if service is not None:
            try:
                service.stop()
            except Exception:  # noqa: BLE001 — stop() is documented never to raise
                logger.debug("voice output stop failed", exc_info=True)
        if self._speaking:
            self._set_speaking(False)

    # ------------------------------------------------------------------
    # Streaming speech (Servonaut SSE path)
    # ------------------------------------------------------------------
    #
    # On the streaming provider path speech starts mid-reply: token
    # deltas feed a per-turn sentence chunker, the first complete
    # sentence opens an utterance session on the output service (and, in
    # conversation mode, drives THINKING -> SPEAKING), later sentences
    # queue behind it, and the finalise path flushes the remainder and
    # ends the session. The session's exactly-once completion callback
    # is what closes SPEAKING — never per-sentence events, which would
    # reopen the microphone mid-reply. The generic (non-streaming)
    # providers keep the final-reply path in ``_maybe_speak_reply``.

    def _begin_turn_speech(self) -> None:
        """Arm streaming speech for one Servonaut turn. Cheap, no probes.

        Only the text-level switches are consulted here; availability
        (deps, model, device) blocks, so it is probed off the event loop
        when the first sentence arrives. When spoken replies are off, or
        no output service is wired, the turn simply streams silently.
        """
        self._turn_chunker = None
        self._turn_speech_session = None
        self._turn_speech_suppressed = False
        voice_config = self._voice_config()
        if (self._collapsed or self._turn_muted
                or not bool(getattr(voice_config, "tts_enabled", False))):
            return
        if self._voice_output_service() is None:
            return
        from servonaut.services.voice_stream_chunker import VoiceStreamChunker
        self._turn_chunker = VoiceStreamChunker()

    async def _stream_speech_feed(self, delta: str) -> None:
        """Advance the turn's chunker with one token delta; speak sentences."""
        if self._turn_chunker is None or self._turn_speech_suppressed:
            return
        try:
            sentences = self._turn_chunker.feed(delta)
        except Exception:  # noqa: BLE001 — a chunker fault must not kill the stream
            logger.debug("stream speech chunker failed", exc_info=True)
            self._turn_chunker = None
            return
        for sentence in sentences:
            await self._stream_speech_emit(sentence)

    async def _stream_speech_emit(self, sentence: str) -> None:
        """Gate one sentence and hand it to the utterance session."""
        if self._collapsed or self._turn_muted or self._turn_speech_suppressed:
            return
        spoken = resolve_spoken_sentence(
            sentence,
            demo_mode=bool(getattr(self.app, "demo_mode", False)),
            scrub=getattr(
                getattr(self.app, "redaction_service", None),
                "scrub_stream",
                None,
            ),
        )
        if not spoken:
            return
        if self._turn_speech_session is None:
            if not await self._start_turn_speech_session():
                return
        try:
            self._turn_speech_session.enqueue(spoken)
        except Exception:  # noqa: BLE001 — enqueue is documented never to raise
            logger.debug("stream speech enqueue failed", exc_info=True)

    async def _start_turn_speech_session(self) -> bool:
        """First sentence of the turn: open the session, enter SPEAKING.

        Mirrors :meth:`_maybe_speak_reply`'s ordering rules: the
        availability probe runs off the event loop (the first one does a
        blocking device enumeration), the previous utterance is stopped
        (a reply must supersede, not queue behind, the one being read),
        and the cancellation epoch is pinned synchronously after that
        stop so an interrupt landing mid-turn retires every sentence
        still to come.
        """
        generation = self._voice_generation
        if self._collapsed or self._turn_muted:
            return False
        service = self._voice_output_service()
        if service is None:
            self._turn_speech_suppressed = True
            return False
        try:
            available = await asyncio.to_thread(service.is_available)
        except Exception:  # noqa: BLE001 — a broken probe must not break the stream
            logger.debug("voice output availability probe failed", exc_info=True)
            available = False
        if not self._voice_is_current(generation):
            return False
        if not available:
            # Quiet skip, same as _do_speak: the readiness story lives in
            # Settings, and a toast per streamed turn would nag.
            self._turn_speech_suppressed = True
            return False
        try:
            service.stop()
        except Exception:  # noqa: BLE001 — stop() is documented never to raise
            logger.debug("voice output stop failed", exc_info=True)
        epoch_fn = getattr(service, "current_epoch", None)
        epoch = epoch_fn() if callable(epoch_fn) else None
        # Newest-owner token for the speaking indicator, shared with the
        # final-reply workers so whichever speech surface ran last owns
        # the flag.
        self._speak_seq += 1
        seq = self._speak_seq
        try:
            self._turn_speech_session = service.begin_utterance(
                on_complete=lambda played, seq=seq: (
                    self._post_stream_speech_complete(seq, played)
                ),
                epoch=epoch,
            )
        except Exception:  # noqa: BLE001 — begin_utterance is documented never to raise
            logger.debug("could not open an utterance session", exc_info=True)
            self._turn_speech_suppressed = True
            return False
        # A session can be born superseded: a cross-thread stop() (an
        # interrupt, or a superseding turn) landing between the epoch pin
        # above and begin_utterance retires it on the spot — its
        # completion has already fired, with the CURRENT seq, so the
        # seq-guarded cleanup ran before ``_set_speaking(True)`` would.
        # Entering SPEAKING here would wedge the loop behind a session
        # that can never complete again. Keep the retired session in
        # place (it silently swallows the rest of the turn's sentences,
        # exactly like a live session an interrupt retires) and report
        # failure so no speech state is entered. ``is True``: test
        # doubles must not read as settled.
        if getattr(self._turn_speech_session, "is_settled", False) is True:
            return False
        # Bridge the conversation loop into SPEAKING before the first
        # audio plays. THINKING -> SPEAKING while deltas still arrive is
        # a legal edge — the mic is closed in both states. The thread
        # hop keeps the service's callbacks off the UI thread, where the
        # marshalling helpers expect them.
        convo = self._conversation_service() if self._conversation_active else None
        if convo is not None:
            try:
                await asyncio.to_thread(convo.speaking_started)
            except Exception:  # noqa: BLE001 — a state hiccup must not silence the reply
                logger.debug("conversation speaking_started failed", exc_info=True)
        self._set_speaking(True)
        return True

    def _post_stream_speech_complete(self, seq: int, played: bool) -> None:
        """Utterance completion (any thread) -> UI thread."""
        self._convo_marshal(self._handle_stream_speech_complete, seq, played)

    def _handle_stream_speech_complete(self, seq: int, played: bool) -> None:
        """The streamed utterance finished playing or was cut short.

        Only the newest speech owner may act — a superseded session's
        completion must not wipe the indicator (or reopen the mic) under
        its replacement. ``speaking_finished`` is a strict no-op outside
        conversation SPEAKING, so firing it after an interrupt already
        moved the machine is safe.
        """
        if seq != self._speak_seq:
            return
        self._set_speaking(False)
        if self._conversation_active:
            self._convo_call("speaking_finished")

    def _finish_turn_speech(self) -> Tuple[bool, bool]:
        """Turn finalised: flush the chunker, end the utterance session.

        Returns:
            ``(streamed, owns_edge)``. ``streamed`` is True when a
            streaming session spoke (any of) this reply — the final-reply
            speech path must not run, it would read the reply again.
            ``owns_edge`` is True only when that session is still live,
            i.e. the conversation SPEAKING -> LISTENING edge belongs to
            its completion callback. A session whose exactly-once
            completion has ALREADY fired (an interrupt or a superseding
            turn stopped playback mid-stream) can never fire again, so
            it does not own the edge: the finalise path must resume the
            conversation loop itself, or a transcript dropped as
            ``drop_busy`` while this turn was still streaming leaves the
            loop stranded in THINKING with the microphone closed.
        """
        chunker = self._turn_chunker
        session = self._turn_speech_session
        self._turn_chunker = None
        self._turn_speech_session = None
        self._turn_speech_suppressed = False
        if session is None:
            return (False, False)
        # ``is True``: the session may be a test double whose attribute
        # is not a real bool; only an explicit True means settled.
        settled = getattr(session, "is_settled", False) is True
        if settled:
            # Retired mid-stream: enqueues would be dropped and end()
            # fires nothing, so skip the flush and report the spent edge.
            try:
                session.end()
            except Exception:  # noqa: BLE001 — end() is documented never to raise
                logger.debug("utterance session end failed", exc_info=True)
            return (True, False)
        if chunker is not None:
            try:
                for sentence in chunker.flush():
                    spoken = resolve_spoken_sentence(
                        sentence,
                        demo_mode=bool(getattr(self.app, "demo_mode", False)),
                        scrub=getattr(
                            getattr(self.app, "redaction_service", None),
                            "scrub_stream",
                            None,
                        ),
                    )
                    if spoken:
                        session.enqueue(spoken)
            except Exception:  # noqa: BLE001 — the flush must not break finalise
                logger.debug("stream speech flush failed", exc_info=True)
        try:
            session.end()
        except Exception:  # noqa: BLE001 — end() is documented never to raise
            logger.debug("utterance session end failed", exc_info=True)
        return (True, True)

    def _abort_turn_speech(self) -> None:
        """Error/cancel path: silence mid-reply speech, settle the session.

        A turn that ends as an Error bubble must not keep reading the
        prose it streamed before failing. Stopping the service retires
        the session (its completion fires with ``played_to_end=False``,
        which closes SPEAKING through the normal callback); the
        follow-up ``end()`` is belt-and-braces for a service whose stop
        failed, so the conversation loop can never be stranded.
        """
        session = self._turn_speech_session
        self._turn_chunker = None
        self._turn_speech_session = None
        self._turn_speech_suppressed = False
        if session is None:
            return
        service = self._voice_output_service()
        if service is not None:
            try:
                service.stop()
            except Exception:  # noqa: BLE001 — stop() is documented never to raise
                logger.debug("voice output stop failed", exc_info=True)
        try:
            session.end()
        except Exception:  # noqa: BLE001 — end() is documented never to raise
            logger.debug("utterance session end failed", exc_info=True)

    # ------------------------------------------------------------------
    # Hands-free conversation mode
    # ------------------------------------------------------------------

    def _conversation_service(self) -> Optional[Any]:
        """The conversation-loop controller, or None when not wired up."""
        try:
            return getattr(self.app, "voice_conversation_service", None)
        except Exception:  # noqa: BLE001 — no active app during teardown/tests
            return None

    def _toggle_conversation(self) -> None:
        """The one conversation control: start, interrupt, or stop.

        Idle: start the loop (readiness is checked on a worker — every
        probe blocks). Speaking: cut the reply short and listen again.
        Any other active state: end the session cleanly.
        """
        if self._collapsed or self._conversation_starting:
            return
        service = self._conversation_service()
        if service is None:
            self.app.notify(
                tr("Conversation mode unavailable."),
                severity="warning",
                markup=False,
            )
            return

        if self._conversation_active:
            if self._conversation_state == "speaking":
                self._convo_call("interrupt")
            else:
                self._convo_call("stop")
            return

        voice_config = self._voice_config()
        if voice_config is not None and not voice_config.enabled:
            self.app.notify(
                tr(
                    "Voice input is switched off — enable it in "
                    "Settings > Voice input first."
                ),
                severity="warning",
                markup=False,
            )
            return

        # A push-to-talk capture in flight owns the input service; the
        # loop must not steal the stream from under it.
        if self._capture_pending or self._recording or self._transcribing or self._starting:
            self.app.notify(
                tr("Finish the current dictation before starting a conversation."),
                severity="warning",
                markup=False,
            )
            return

        self._conversation_starting = True
        self.run_worker(
            self._do_start_conversation(service, generation=self._voice_generation),
            exclusive=False,
            name="voice_convo_start",
            # Own group: stop/reply_started can block briefly on stream
            # teardown, and neither the capture group (``voice``) nor the
            # exclusive chat group may be disturbed by loop control.
            group="voice_convo",
        )

    def _maybe_autostart_conversation(self) -> None:
        """Start the loop on mount when the user opted in via Settings.

        ``voice.conversation_mode`` is the default-on-open switch; the
        toggle key remains the per-session control either way. Quietly
        skipped when voice is off or the controller is missing — an
        unconfigured install must not greet every panel open with a toast
        about a feature it never asked for.
        """
        if self._collapsed:
            return
        voice_config = self._voice_config()
        if voice_config is None or not getattr(voice_config, "enabled", False):
            return
        if not getattr(voice_config, "conversation_mode", False):
            return
        service = self._conversation_service()
        if service is None or self._conversation_active or self._conversation_starting:
            return
        self._conversation_starting = True
        self.run_worker(
            self._do_start_conversation(service, generation=self._voice_generation),
            exclusive=False,
            name="voice_convo_autostart",
            group="voice_convo",
        )

    def _vad_model_ok(self) -> bool:
        """Whether the voice-activity model the loop needs is on disk.

        Asks the setup service when there is one: it knows which models
        root this build's voice engines load from, which on the packaged
        desktop is not necessarily this process's default.
        """
        try:
            setup = getattr(self.app, "voice_setup_service", None)
            if setup is not None:
                return bool(setup.is_vad_model_present())
            from servonaut.services.voice_engines import (
                is_silero_vad_model_present,
            )
            return is_silero_vad_model_present()
        except Exception:  # noqa: BLE001 — a broken probe reads as not ready
            logger.debug("voice-activity model probe failed", exc_info=True)
            return False

    async def _do_start_conversation(
        self, service: Any, *, generation: int | None = None,
    ) -> None:
        """Worker: probe readiness, then start the loop.

        Every probe here blocks (device enumeration, model stat), so the
        whole readiness pass runs off the event loop. The verdicts feed
        the pure :func:`resolve_conversation_start`, which either clears
        the start or names the FIRST missing piece and where to fix it.
        """
        generation = self._voice_generation if generation is None else generation
        self._conversation_starting = True
        try:
            if self._voice_is_current(generation):
                await self._start_conversation_for_generation(service, generation)
        finally:
            self._conversation_starting = False

    async def _start_conversation_for_generation(self, service: Any, generation: int) -> None:
        """Finish readiness/start before a retired attempt may be replaced."""
        voice_config = self._voice_config()
        input_service = getattr(self.app, "voice_input_service", None)
        input_available = False
        input_reason = ""
        if input_service is not None:
            try:
                input_available = await asyncio.to_thread(input_service.is_available)
            except Exception:  # noqa: BLE001 — a broken probe reads as unavailable
                logger.debug("voice input probe failed", exc_info=True)
            if not input_available:
                try:
                    input_reason = input_service.unavailable_reason() or ""
                except Exception:  # noqa: BLE001 — the reason is best-effort
                    input_reason = ""

        stt_model_ok = True
        if input_available:
            stt_model_ok = not await self._model_missing_reason()

        vad_model_ok = await asyncio.to_thread(self._vad_model_ok)

        # Spoken replies off means playback never runs this session, so
        # its readiness is irrelevant — probing it anyway would gate a
        # dictation-only loop on a synthesis stack it will never touch.
        tts_enabled = bool(getattr(voice_config, "tts_enabled", False))
        output_available = False
        output_reason = ""
        if tts_enabled:
            output_service = self._voice_output_service()
            if output_service is not None:
                try:
                    output_available = await asyncio.to_thread(
                        output_service.is_available
                    )
                except Exception:  # noqa: BLE001 — a broken probe reads as unavailable
                    logger.debug("voice output probe failed", exc_info=True)
                if not output_available:
                    try:
                        output_reason = output_service.unavailable_reason() or ""
                    except Exception:  # noqa: BLE001 — the reason is best-effort
                        output_reason = ""

        message = resolve_conversation_start(
            voice_enabled=bool(getattr(voice_config, "enabled", False)),
            input_available=input_available,
            input_reason=input_reason,
            stt_model_ok=stt_model_ok,
            vad_model_ok=vad_model_ok,
            output_available=output_available,
            output_reason=output_reason,
            tts_enabled=tts_enabled,
        )
        if not self._voice_is_current(generation):
            return
        if message:
            self.app.notify(message, severity="warning", markup=False)
            return

        # Callbacks before start(): the first state transition fires from
        # inside start(), and it must not be lost.
        service.set_state_callback(self._voice_callback(self._post_convo_state, generation))
        service.set_transcript_callback(self._voice_callback(self._post_convo_transcript, generation))
        service.set_error_callback(self._voice_callback(self._post_convo_error, generation))
        service.set_stopped_callback(self._voice_callback(self._post_convo_stopped, generation))
        try:
            await asyncio.to_thread(service.start)
        except asyncio.CancelledError:
            # The panel went away (unmount cancels its workers) while
            # start() was still running on the executor thread — and that
            # thread WILL finish the start, opening a microphone nobody
            # owns. Retire the orphan from a plain daemon thread: workers
            # are cancelled with us, and the stop must wait for start()
            # to actually land before it can take effect.
            threading.Thread(
                target=_stop_orphaned_conversation,
                args=(service,),
                name="voice-convo-abort",
                daemon=True,
            ).start()
            raise
        except Exception as exc:  # noqa: BLE001 — VoiceConversationError and friends
            logger.debug("conversation start failed", exc_info=True)
            self.app.notify(
                str(exc) or tr("Could not start conversation mode."),
                severity="error",
                markup=False,
            )
            return

        if not self._voice_is_current(generation):
            self._teardown_conversation()
            return
        self._conversation_active = True
        if self._conversation_state == "idle":
            self._conversation_state = "listening"
        self._sync_convo_button()
        self._update_stats()
        self.app.notify(
            tr(
                "Conversation mode on — speak when ready. {key} stops it.",
                key=_CONVO_TOGGLE_KEY,
            ),
            severity="information",
            markup=False,
        )

    def _convo_call(self, method_name: str) -> None:
        """Dispatch one loop-control call on the conversation worker group.

        ``stop`` / ``reply_started`` / ``interrupt`` can block briefly on
        stream teardown, so none of them may run on the event loop; and
        the service fires its callbacks from the calling thread, so the
        thread hop also keeps them where the marshalling helpers expect
        them. Unknown methods and dispatch failures are quietly logged —
        loop control is best-effort by design.
        """
        service = self._conversation_service()
        if service is None:
            return
        method = getattr(service, method_name, None)
        if not callable(method):
            return
        try:
            self.run_worker(
                self._do_convo_call(method, method_name, generation=self._voice_generation),
                exclusive=False,
                name=f"voice_convo_{method_name}",
                group="voice_convo",
            )
        except Exception:  # noqa: BLE001 — a teardown-time dispatch may find no app
            logger.debug("could not dispatch %s", method_name, exc_info=True)

    async def _do_convo_call(
        self, method: Any, method_name: str, *, generation: int | None = None,
    ) -> None:
        """Worker: run one (possibly blocking) loop-control call."""
        generation = self._voice_generation if generation is None else generation

        def call_if_current() -> None:
            if self._voice_is_current(generation):
                method()

        try:
            await asyncio.to_thread(call_if_current)
        except Exception:  # noqa: BLE001 — control calls are documented never to raise
            logger.debug("conversation %s failed", method_name, exc_info=True)

    # -- callback marshalling (service threads -> UI thread) -----------

    def _voice_callback(self, handler: Any, generation: int) -> Any:
        """Retire callbacks queued by audio sessions before a collapse."""
        def deliver_if_current(*args: Any) -> None:
            if self._voice_is_current(generation):
                handler(*args)

        return lambda *args: self._convo_marshal(deliver_if_current, *args)

    def _convo_marshal(self, handler: Any, *args: Any) -> None:
        """Run *handler* on the UI thread, wherever we were called from.

        Service callbacks usually arrive from the loop's worker threads,
        where ``call_from_thread`` is the only safe road to a widget. A
        transition the panel itself drove inline (teardown paths) arrives
        already ON the UI thread — detected by comparing thread identity
        against the app's, NOT by catching ``call_from_thread``'s error:
        that call also re-raises exceptions the handler itself raised
        after running (possibly with side effects) on the UI thread, and
        a blanket catch-and-retry would execute such a handler a second
        time. Handlers guard their widget access, so the no-app case
        degrades to a debug line either way.
        """
        try:
            app = self.app
        except Exception:  # noqa: BLE001 — no active app during teardown/tests
            app = None
        # ``App._thread_id`` is private Textual API (present on the
        # pinned 8.x line). If an upgrade ever renames it, the getattr
        # yields None and the comparison goes False — so a running event
        # loop on THIS thread is accepted as a second signal, keeping
        # UI-thread calls direct instead of routing them into
        # ``call_from_thread`` (which raises when called from its own
        # thread, silently eating every teardown-path update below).
        on_ui_thread = (
            app is None
            or getattr(app, "_thread_id", None) == threading.get_ident()
        )
        if not on_ui_thread:
            try:
                asyncio.get_running_loop()
                on_ui_thread = True
            except RuntimeError:
                pass
        if on_ui_thread:
            try:
                handler(*args)
            except Exception:  # noqa: BLE001 — a UI update must never kill the loop
                logger.debug("conversation UI update failed", exc_info=True)
            return
        try:
            app.call_from_thread(handler, *args)
        except Exception:  # noqa: BLE001 — handler failure, or the app is gone
            logger.debug("conversation UI update failed", exc_info=True)

    def _post_convo_state(self, state: Any) -> None:
        self._convo_marshal(
            self._apply_convo_state, getattr(state, "value", str(state))
        )

    def _post_convo_transcript(self, text: str) -> None:
        self._convo_marshal(self._handle_convo_transcript, text)

    def _post_convo_error(self, message: str) -> None:
        self._convo_marshal(self._handle_convo_error, message)

    def _post_convo_stopped(self, reason: str) -> None:
        self._convo_marshal(self._handle_convo_stopped, reason)

    # -- UI-thread handlers --------------------------------------------

    def _apply_convo_state(self, state_value: str) -> None:
        """Mirror a loop state change into the panel's indicators."""
        if self._collapsed:
            return
        self._conversation_state = state_value
        if state_value != "idle":
            # A live transition proves the session is on, whatever the
            # start worker has gotten around to recording.
            self._conversation_active = True
        self._sync_convo_button()
        self._update_stats()

    def _handle_convo_transcript(self, text: str) -> None:
        """Deliver (or safely drop) one finished utterance.

        The loop is already in THINKING with the mic closed when this
        fires. The decision matrix is pure
        (:func:`resolve_transcript_action`); this method wires each
        verdict:

        - ``send``: render the transcript into the input box and go
          through the ordinary :meth:`_send`, so a spoken turn is
          indistinguishable downstream from a typed one.
        - ``drop_modal`` / ``drop_empty``: nothing is sent — the modal
          rule is absolute — and ``reply_finished`` resumes listening.
        - ``drop_busy``: nothing is sent AND the loop is left in
          THINKING: the in-flight turn's completion hooks own the
          machine, and resuming listening early would reopen the mic
          under that turn's spoken reply.
        """
        if self._collapsed:
            return
        action = resolve_transcript_action(
            text,
            modal_blocking=self._modal_blocking(),
            thinking=self._thinking,
        )
        if action == "send":
            try:
                self._render_conversation_transcript(text)
                self._send()
            except Exception:  # noqa: BLE001 — a failed send must not strand the loop
                # Render (the demo-mode scrub included — failing here
                # keeps the raw transcript OFF the screen, matching the
                # fail-closed spoken-path helpers) or dispatch raised.
                # Without the guard the exception would die in the
                # marshalling wrapper and leave the loop in THINKING
                # with the microphone closed; the ``_thinking`` check
                # below resumes listening instead whenever no turn
                # actually started.
                logger.debug("conversation send failed", exc_info=True)
            if not self._thinking:
                # _send has silent early-outs after the verdict was
                # decided (input box gone, or demo-mode scrubbing left
                # nothing to send). No turn started, so no completion
                # hook will ever fire reply_finished — resume listening
                # here or the loop is stranded in THINKING.
                self._convo_call("reply_finished")
            return
        if action == "drop_modal":
            # Resume listening BEFORE the toast: if the notify raises on
            # a dying panel the loop must not be left stuck in THINKING.
            self._convo_call("reply_finished")
            self.app.notify(
                tr(
                    "Heard you, but a confirmation dialog is open — "
                    "close it and say that again."
                ),
                severity="warning",
                markup=False,
            )
            return
        if action == "drop_busy":
            self.app.notify(
                tr(
                    "Heard you, but a reply is still streaming — "
                    "say that again in a moment."
                ),
                severity="warning",
                markup=False,
            )
            return
        # drop_empty — the service filters empty transcripts itself, so
        # this is purely defensive: resume listening, burn nothing.
        self._convo_call("reply_finished")

    def _render_conversation_transcript(self, transcript: str) -> None:
        """Put the utterance into the input box the send will read.

        Replaces the box outright: in a hands-free session the box is the
        loop's staging area, not a draft under composition. Demo mode
        scrubs first — a transcript is on-screen content.
        """
        try:
            inp = self.query_one("#chat-input", TextArea)
        except Exception:  # noqa: BLE001 — panel closed mid-delivery
            return
        if getattr(self.app, "demo_mode", False):
            redactor = getattr(self.app, "redaction_service", None)
            if redactor is not None:
                transcript = redactor.scrub_stream(transcript)
        inp.load_text(transcript)

    def _handle_convo_error(self, message: str) -> None:
        """Surface a loop failure; the stopped callback lands right after."""
        self.app.notify(
            message or tr("Conversation mode failed."),
            severity="error",
            markup=False,
        )

    def _handle_convo_stopped(self, reason: str) -> None:
        """The loop landed in IDLE: clear the session and word the notice."""
        self._conversation_active = False
        self._conversation_state = "idle"
        if reason == "idle_timeout":
            voice_config = self._voice_config()
            seconds = getattr(voice_config, "conversation_idle_seconds", 60)
            self.app.notify(
                tr(
                    "Stopped listening — no speech for {seconds}s. "
                    "{key} starts a new conversation.",
                    seconds=seconds, key=_CONVO_TOGGLE_KEY,
                ),
                severity="information",
                markup=False,
            )
        elif reason == "user":
            self.app.notify(
                tr("Conversation mode off."),
                severity="information",
                markup=False,
            )
        # "error": the error callback already explained itself.
        self._sync_convo_button()
        self._update_stats()

    # -- helpers --------------------------------------------------------

    def _modal_blocking(self) -> bool:
        """Whether a modal (any confirmation included) is on the stack."""
        try:
            stack = self.app.screen_stack
        except Exception:  # noqa: BLE001 — no app means nothing safe to send to
            return True
        return is_modal_blocking(stack)

    def _sync_convo_button(self) -> None:
        """Repaint the conversation button for the current state."""
        try:
            btn = self.query_one("#btn-chat-convo", Button)
        except Exception:  # noqa: BLE001 — nothing to paint before compose
            return
        btn.label = conversation_button_label(self._conversation_state)
        if self._conversation_state != "idle":
            btn.add_class("convo-active")
        else:
            btn.remove_class("convo-active")

    def _notify_convo_reply_done(self, spoke: bool) -> None:
        """A chat turn settled: resume listening unless playback owns it.

        When a speak worker was dispatched the SPEAKING -> LISTENING edge
        belongs to :meth:`_do_speak`; calling ``reply_finished`` here too
        would reopen the microphone under the reply being read aloud.
        """
        if self._collapsed or not self._conversation_active or spoke:
            return
        self._convo_call("reply_finished")

    def _teardown_conversation(self) -> None:
        """Unmount-time stop: no callbacks, no toasts, no orphan capture.

        Callbacks are unregistered BEFORE the stop so the teardown cannot
        trigger UI work against a panel that is going away.

        Unconditional on purpose — not gated on ``_conversation_active``:
        a start worker cancelled mid-``start()`` never sets that flag even
        though the loop may already be live (or about to be), so the flag
        proves nothing at unmount. ``stop()`` is documented as a safe
        no-op when the loop is idle, and it is called with ``join=False``
        because this runs on the UI thread — joining a listener thread
        that is mid-transcription would freeze the whole interface.
        """
        self._conversation_active = False
        self._conversation_state = "idle"
        service = self._conversation_service()
        if service is None:
            return
        try:
            service.set_state_callback(None)
            service.set_transcript_callback(None)
            service.set_error_callback(None)
            service.set_stopped_callback(None)
            service.stop(join=False)
        except Exception:  # noqa: BLE001 — teardown must never block the unmount
            logger.debug("conversation teardown failed", exc_info=True)

    def _send(self) -> None:
        """Read the input field and dispatch the message as a worker."""
        if self._collapsed or self._thinking:
            return
        try:
            inp = self.query_one("#chat-input", TextArea)
        except Exception:
            return

        text = inp.text.strip()
        if not text:
            return
        try:
            instance, effective_text = self._resolve_active_instance(text)
        except AmbiguousInstanceError as ambiguous:
            # Nothing is sent; the text stays in the box to name one server.
            self.app.notify(str(ambiguous), severity="warning", markup=False)
            return

        self._turn_target = (deepcopy(instance), effective_text)
        self._turn_muted = False

        # The user has moved on: a reply still being read aloud from the
        # previous turn must stop before the next one dispatches.
        self._interrupt_speech()

        inp.load_text("")
        self._thinking = True
        self._show_thinking()

        # Risk register §4: keep the streaming consumer in a dedicated
        # worker group so it doesn't collide with memory probes or
        # other background work. ``ai_chat`` is the chat-panel canonical
        # group name for this and related workers (topup, history load).
        self.run_worker(
            self._do_send(text),
            exclusive=False,
            name="ai_chat_send",
            group="ai_chat",
        )

        # A typed send while the loop listens must close the microphone
        # first (half-duplex): reply_started is a no-op when the turn came
        # from a transcript (the loop is already THINKING) and for plain,
        # non-conversation sends.
        if self._conversation_active:
            self._convo_call("reply_started")

    async def _do_send(self, text: str) -> None:
        """Worker: send message to AI and refresh display.

        Wave-3 dispatch: if the active provider is Servonaut AI we route
        through :meth:`_do_send_servonaut` for streaming + tool-use; for
        any other provider the existing chat-service path runs unchanged.
        """
        ChatPanel._clear_last_turn_debit(self)
        self._update_stats()
        active_provider = self._active_provider_name()
        if active_provider == "servonaut":
            await self._do_send_servonaut(text)
            return

        try:
            chat_service = self._get_chat_service()
            if chat_service is None:
                return
            # Resolve active instance and strip any @prefix from the text.
            inst, effective_text = self._turn_target or self._resolve_active_instance(text)
            if inst:
                # One memory record per server: a team's copy of a server the
                # user owns stands for the user's own row, as on the hosted path.
                from servonaut.services.memory.team_fold import own_row_for
                inst = own_row_for(self.app, inst) or inst
            instance_id = inst.get("id") if inst else None
            instance_name = inst.get("name") if inst else None
            memory_provider = instance_provider(inst) if inst else "custom"
            # Asked before anything is sent: the turn waits for the answer.
            await self._settle_memory_consent(inst, effective_text)

            # The lookup awaits, so it runs before the session is read: a
            # session replaced meanwhile cannot receive a request built for
            # another one.
            team_found = (
                await self._team_shared_for_turn(inst, effective_text, single=True)
                if inst else {}
            )
            if self._session is None:
                self._session = chat_service.create_session()
            team_kwargs: Dict[str, Any] = {}
            if team_found.get(str(instance_id or "")) is not None:
                team_kwargs = {
                    "shared_memory": team_found[str(instance_id)],
                    "team_label": self._team_label(),
                }
            result = await chat_service.send_message(
                self._session,
                effective_text,
                status_callback=self._update_thinking_status,
                instance_id=instance_id,
                instance_name=instance_name,
                instance_provider=memory_provider,
                ai_provider=active_provider,
                confirm_tool=self._own_key_confirm(self._session),
                **team_kwargs,
            )
            self._total_tokens += result.get("tokens_used", 0)
            cost = result.get("estimated_cost")
            if cost is not None:
                self._total_cost += cost
            self._model = result.get("model", "") or self._model
        except Exception as exc:
            from servonaut.services.chat_service import ChatMessage
            if self._session is not None:
                self._session.messages.append(  # type: ignore[union-attr]
                    ChatMessage(role="assistant", content=f"Error: {exc}")  # not-ui: stored message
                )
        finally:
            self._thinking = False
            self._finish_own_key_turn()

    def _finish_own_key_turn(self) -> None:
        """Redraw after an own-key turn and hand the turn back to voice mode.

        Called from ``_do_send``'s ``finally`` (no ``return`` there, so a
        cancellation still propagates). Quitting while a tool prompt is open
        removes the panel's widgets before the worker finishes: then there
        is nothing left to redraw.
        """
        try:
            self._hide_thinking()
            self._refresh_messages()
        except NoMatches:
            return
        # The reply is the session's newest message by now (appended by
        # send_message on success, or the Error placeholder the speak
        # decision filters out).
        spoke = self._speak_last_reply()
        # Conversation loop: with nothing to speak the turn is over and
        # listening resumes; with playback dispatched the speak worker owns
        # the SPEAKING -> LISTENING edge.
        self._notify_convo_reply_done(bool(spoke))

    def _own_key_confirm(self, session: Any) -> Callable[[Any], Awaitable[bool]]:
        """The approval prompt for a tool call of the own-key chat turn of *session*.

        The same dialogs as the Servonaut AI chat (yes/no, or a typed
        confirmation for a dangerous tool), pushed from the send worker.
        When the chat moved to another session before or while asking, the
        answer does not count and the tool does not run.
        """
        from servonaut.screens.tool_confirm_modal import build_modal_confirm
        from servonaut.services.ai_tool_bridge import ToolConfirmDenied
        from servonaut.services.chat_tools import (
            ALLOW_ALL_FOR_CHAT, APPROVED_FOR_CHAT, allow_all_covers,
        )

        # The "Allow all" button only where it would cover the call.
        # TRANSLATORS: starts the sentence "{requester} wants to run this tool."
        requester = trc("who asks to run a tool", "The AI model")
        ask_covered = build_modal_confirm(self.app, offer_allow_all=True, requester=requester)
        ask_plain = build_modal_confirm(self.app, requester=requester)
        moved_on = "the chat moved to another conversation"  # not-ui: told to the AI model

        async def confirm(call: Any) -> Any:
            if self._session is not session:
                raise ToolConfirmDenied(moved_on, reason="session_changed")
            # "Allow all for this chat" covers later standard calls of this
            # session only (never a dangerous one); it lives in memory only.
            covered = allow_all_covers(call.tool, call.guard_level)
            if covered and getattr(self, "_tools_allowed_for", None) is session:
                return APPROVED_FOR_CHAT
            ask = ask_covered if covered else ask_plain
            wait = self._tool_confirm_seconds()
            try:
                # The prompt closes itself when the wait is over.
                answer = await asyncio.wait_for(ask(call), timeout=wait)
            except asyncio.TimeoutError:
                raise ToolConfirmDenied(
                    f"no answer within {wait:g} s", reason="confirm_timeout",  # not-ui: told to the AI model
                ) from None
            if self._session is not session:
                raise ToolConfirmDenied(moved_on, reason="session_changed")
            if answer == ALLOW_ALL_FOR_CHAT and covered:
                self._tools_allowed_for = session
            return answer

        return confirm

    def _tool_confirm_seconds(self) -> float:
        """How long a tool prompt waits (``ai_provider.tool_confirm_timeout_seconds``)."""
        import math

        try:
            value = self.app.config_manager.get().ai_provider.tool_confirm_timeout_seconds
        except Exception:  # noqa: BLE001 — a stand-in config
            value = None
        if isinstance(value, bool) or not isinstance(value, (int, float)) \
                or not math.isfinite(value) or value <= 0:
            from servonaut.services.ai_tool_bridge import _DEFAULT_CONFIRM_TIMEOUT_SECONDS

            return float(_DEFAULT_CONFIRM_TIMEOUT_SECONDS)
        return float(value)

    # ------------------------------------------------------------------
    # Servonaut streaming path (T5 + T6 + T8 + T10)
    # ------------------------------------------------------------------

    async def _do_send_servonaut(self, text: str) -> None:
        """Worker: stream a Servonaut-AI chat turn, cancellation-safe.

        Every settled path inside :meth:`_run_servonaut_turn` clears
        ``_thinking`` itself, so ``_thinking`` still True in the finally
        means the coroutine exited without settling — in practice a
        worker cancellation (``CancelledError`` is a ``BaseException``
        the streaming body deliberately does not catch; the in-app
        trigger is loading a previous conversation, whose exclusive
        ``ai_chat`` worker cancels an in-flight send). Without this
        cleanup the typed-send guard stays locked, the spinner never
        leaves, and the conversation loop is stranded in THINKING with
        the microphone closed.
        """
        try:
            await self._run_servonaut_turn(text)
        finally:
            if self._thinking:
                self._thinking = False
                # A cancelled turn must not keep speaking sentences it
                # streamed before the cancellation, and its utterance
                # session must settle (completion fires False) so the
                # conversation loop cannot hang in SPEAKING.
                self._abort_turn_speech()
                # Widget work is guarded: an unmount-driven cancellation
                # may find the panel already torn down, and an exception
                # here would swallow the CancelledError this finally is
                # running under.
                try:
                    self._hide_thinking()
                    self._refresh_messages()
                except Exception:  # noqa: BLE001 — cleanup on a dying panel
                    logger.debug("post-cancel chat cleanup failed", exc_info=True)
                # A cancelled turn resumes listening explicitly — the
                # loop must never be stranded in THINKING.
                self._notify_convo_reply_done(False)

    async def _run_servonaut_turn(self, text: str) -> None:
        """Stream one Servonaut-AI chat turn end-to-end.

        C1 — refactored from a 136-LoC monolith into an orchestrator that
        delegates to three focused helpers:

        - :meth:`_servonaut_build_request_body` assembles the SSE request.
        - :meth:`_servonaut_consume_stream` opens the stream and yields events.
        - :meth:`_servonaut_handle_event` dispatches one event at a time.

        Risk register §4: ``ping`` events are absorbed inside ``ai_sse``
        so the UI thread never sees them.
        """
        from servonaut.services.chat_service import ChatMessage

        provider = getattr(self.app, "servonaut_provider", None)
        if provider is None:
            self.app.notify(
                tr("Servonaut AI not initialised."),
                severity="error",
                markup=False,
            )
            self._hide_thinking()
            self._thinking = False
            # The conversation loop closed the mic for this turn; a turn
            # that never started must hand the floor straight back.
            self._notify_convo_reply_done(False)
            return

        chat_service = self._get_chat_service()
        if chat_service is None:
            self._hide_thinking()
            self._thinking = False
            self._notify_convo_reply_done(False)
            return

        inst, effective_text = self._turn_target or self._resolve_active_instance(text)
        # Asked before anything is sent: the turn waits for the answer.
        await self._settle_memory_consent(inst, effective_text)

        # The team lookup awaits, and the session may be replaced meanwhile
        # (a conversation loaded or started): it runs before the session is
        # read, so the message and the request body belong to one session.
        shared = await self._team_shared_for_turn(inst, effective_text)

        if self._session is None:
            self._session = chat_service.create_session()
        self._session.messages.append(  # type: ignore[union-attr]
            ChatMessage(role="user", content=effective_text, provider="servonaut")
        )

        body_kwargs = self._servonaut_build_request_body(
            session_messages=self._session.messages,  # type: ignore[union-attr]
            instance=inst,
            chat_service=chat_service,
            **({"shared": shared} if shared else {}),
        )

        # Reset per-turn tool counter so finalise_turn can tell whether
        # tools ran when accumulated is empty.
        self._turn_tool_calls = 0
        # Arm streaming speech: token deltas feed a sentence chunker so
        # the reply can start being read aloud mid-stream.
        self._begin_turn_speech()
        accumulated = ""
        try:
            async for event in self._servonaut_consume_stream(
                provider, body_kwargs,
            ):
                accumulated = await self._servonaut_handle_event(
                    event, accumulated,
                )
                if event.get("event") == "done":
                    break
        except Exception as exc:
            # Stale conversation_id (deleted from another tab, expired,
            # etc.) → server returns 404 *before* the SSE body opens,
            # which surfaces as NotFoundError pre-stream. Drop the id
            # and retry once with a fresh conversation. We only retry
            # when the original request actually carried an id; a 404
            # without one means something else (route mismatch, etc.)
            # and should fall through to the generic error path.
            if (
                self._is_stale_conversation_404(exc)
                and body_kwargs.get("conversation_id")
                and accumulated == ""
            ):
                logger.info(
                    "ai chat: server 404 on conversation_id=%s — "
                    "dropping stale id and retrying once with a fresh "
                    "conversation",
                    body_kwargs.get("conversation_id"),
                )
                self._remote_conversation_id = None
                body_kwargs["conversation_id"] = None
                self._turn_tool_calls = 0
                try:
                    async for event in self._servonaut_consume_stream(
                        provider, body_kwargs,
                    ):
                        accumulated = await self._servonaut_handle_event(
                            event, accumulated,
                        )
                        if event.get("event") == "done":
                            break
                except Exception as retry_exc:
                    # A turn that ends as an Error bubble must not keep
                    # speaking the prose it streamed before failing.
                    self._abort_turn_speech()
                    self._handle_stream_error(retry_exc, accumulated)
                    self._hide_thinking()
                    self._thinking = False
                    self._refresh_messages()
                    # An errored turn resumes listening explicitly — the
                    # loop must never be stranded in THINKING.
                    self._notify_convo_reply_done(False)
                    return
            else:
                self._abort_turn_speech()
                self._handle_stream_error(exc, accumulated)
                self._hide_thinking()
                self._thinking = False
                self._refresh_messages()
                self._notify_convo_reply_done(False)
                return

        self._finalise_servonaut_turn(chat_service, accumulated)

    @staticmethod
    def _is_stale_conversation_404(exc: BaseException) -> bool:
        """Detect a 404 raised before the stream opens.

        Matches both ``NotFoundError`` (api_client.py exception type)
        and any ``APIError`` carrying ``status == 404``. We don't sniff
        the message text — the server's 404 envelope shape is internal
        and we shouldn't pin to it.
        """
        from servonaut.services.api_client import APIError, NotFoundError

        if isinstance(exc, NotFoundError):
            return True
        if isinstance(exc, APIError) and getattr(exc, "status", None) == 404:
            return True
        return False

    def _servonaut_build_request_body(
        self,
        *,
        session_messages: List[Any],
        instance: Optional[Dict[str, Any]],
        chat_service: Any,
        shared: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Assemble the kwargs for :meth:`ServonautProvider.stream_chat`.

        Memory injection: when ``config.chat_inject_server_memory`` is on
        and the active turn has at least one in-scope instance with local
        memory, prepend a synthetic ``user``-role message containing one
        ``<CONTEXT name="server_memory:...">`` block per instance.  The
        backend chat system prompt teaches the model to trust these as
        ground truth; without them every turn re-runs SSH discovery.
        """
        max_history = getattr(chat_service, "_max_history", 20)
        recent = session_messages[-max_history:]
        api_messages = [
            {"role": m.role, "content": m.content} for m in recent
        ]
        context: Dict[str, Any] = {}
        instance_id = instance.get("id") if instance else None
        if instance_id:
            context["instance_ids"] = [instance_id]

        last_user_text = next(
            (m.content for m in reversed(recent) if m.role == "user"),
            "",
        )
        memory_block = self._build_memory_injection(
            instance=instance,
            prompt=last_user_text,
            **({"shared": shared} if shared else {}),
        )
        if memory_block:
            api_messages = [{"role": "user", "content": memory_block}] + api_messages

        return {
            "messages": api_messages,
            "system_prompt": "",
            "config": self.app.config_manager.get().ai_provider,
            "conversation_id": self._remote_conversation_id,
            "context": context or None,
            "allow_tools": True,
        }

    def _build_memory_injection(
        self,
        *,
        instance: Optional[Dict[str, Any]],
        prompt: str,
        shared: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Return the assembled <CONTEXT> body or empty string.

        Three-state consent gate (config v5+):

        - ``decision == "allowed"`` AND ``chat_inject_server_memory=True``
          → assemble + return body.
        - ``decision == "denied"`` → return "" silently.
        - ``decision == "unset"``  → return "" AND, if there IS an
          in-scope instance with stored memory, schedule the consent
          modal so the user gets prompted exactly when injection would
          have fired.

        *shared* is what teams share, by instance id, already looked up by
        :meth:`_team_shared_for_turn`; no lookup happens here.

        Catches every error so a memory-store hiccup never blocks a
        chat send — the model just falls back to today's behaviour
        (calling ``get_server_memory`` / SSH tools if it needs facts).
        """
        gate = self._memory_gate(instance, prompt, ask=True)
        if gate is None:
            return ""
        config_memory, memory_service, scopes = gate

        from servonaut.services.ai_memory_injector import build_memory_context

        from servonaut.services.memory.memory_consent import MemoryScope, memory_scope

        scope = memory_scope(self.app.config_manager.get(), "servonaut")
        if scope is MemoryScope.NONE:
            # The current wording was not accepted for Servonaut AI (or was
            # declined for it): nothing goes to it.
            if shared:
                self._forget_unused_team_lookups()
            return ""
        full = scope is MemoryScope.FULL
        team_kwargs: Dict[str, Any] = {}
        if shared and full:
            team_kwargs = {"shared": shared, "team_label": self._team_label()}
        if not full:
            # Agreed to the first wording only: probed facts and own findings.
            team_kwargs["include_notes"] = False
        try:
            body, telemetry = build_memory_context(
                instances=scopes,
                prompt=prompt,
                memory_service=memory_service,
                config_memory=config_memory,
                redaction_enabled=getattr(
                    config_memory, "redaction_enabled", True,
                ),
                **team_kwargs,
            )
        except Exception as exc:
            logger.warning("memory injector failed: %s", exc)
            if team_kwargs:
                # No block was built, so no teammate's memory is in use.
                self._forget_unused_team_lookups()
            return ""

        if body:
            logger.info(
                "memory_injector chat=servonaut %s",
                telemetry.as_log_kv(),
            )
        if team_kwargs and not telemetry.team_instances:
            # Teammates' memory was left out (nothing selected, or dropped
            # to fit the request): the banner must not say it is used.
            self._forget_unused_team_lookups()
        return body

    def _forget_unused_team_lookups(self) -> None:
        """Turn every "using teammates' memory" banner state into "nothing"."""
        from servonaut.services.memory.shared_lookup import SharedLookup, SharedState

        stored = getattr(self, "_team_lookups", None) or {}
        for key, lookup in list(stored.items()):
            if lookup is not None and lookup.state is SharedState.AVAILABLE:
                stored[key] = SharedLookup(withheld=lookup.withheld)
        try:
            self._update_memory_banner()
        except Exception:  # noqa: BLE001 — the banner is only a hint
            logger.debug("memory banner not refreshed", exc_info=True)

    def _memory_gate(
        self,
        instance: Optional[Dict[str, Any]],
        prompt: str,
        *,
        ask: bool,
    ) -> Optional[Tuple[Any, Any, List[Any]]]:
        """The consent gate and the in-scope servers of one hosted turn.

        Returns ``(config_memory, memory_service, scopes)`` when memory may
        be injected, else ``None``. *ask* lets an unset consent push the
        consent modal; the team lookup passes ``False`` so it never prompts.
        """
        try:
            config = self.app.config_manager.get()
        except Exception:
            return None

        decision = getattr(config, "chat_inject_server_memory_decision", "unset")
        if decision == "denied":
            return None

        memory_service = getattr(self.app, "memory_service", None)
        config_memory = getattr(config, "memory", None)
        if memory_service is None or config_memory is None:
            return None

        from servonaut.services.ai_memory_injector import resolve_instance_scope
        from servonaut.services.memory.team_fold import memory_fleet_rows, own_row_for

        # One block per server: a team's copy of a server the user owns
        # stands for the user's own row.
        if instance:
            instance = own_row_for(self.app, instance) or instance
        explicit: List[Dict[str, Any]] = [instance] if instance else []
        candidates = memory_fleet_rows(self.app)
        scopes = resolve_instance_scope(
            prompt=prompt,
            explicit=explicit,
            candidate_instances=candidates,
        )
        if not scopes:
            return None

        if decision == "unset":
            # Not answered (the turn asked before it was sent, see
            # _settle_memory_consent, and the user pressed Esc): nothing.
            return None

        if not getattr(config, "chat_inject_server_memory", False):
            # decision=="allowed" but the toggle was flipped off —
            # respect the toggle as the immediate signal.
            return None

        return config_memory, memory_service, scopes

    async def _team_shared_for_turn(
        self,
        instance: Optional[Dict[str, Any]],
        prompt: str,
        *,
        single: bool = False,
    ) -> Dict[str, Any]:
        """What teams share of the servers in scope, by instance id.

        Runs only when memory injection is allowed (consent given, both
        toggles on); otherwise nothing is looked up and ``{}`` comes back.
        Waits at most the configured context timeout, shows
        "Reading team memory…" in the thinking indicator meanwhile, and never
        raises: a locked, slow or failing backend gives ``{}`` and a banner
        sentence. *single* limits the scope to *instance* (the BYO path
        injects one server).
        """
        try:
            return await self._lookup_team_shared(instance, prompt, single)
        except Exception as exc:  # noqa: BLE001 — a send must never break on this
            logger.debug("team memory not looked up (%s)", type(exc).__name__)
            return {}
        finally:
            # Whatever happened, the banner shows this turn's outcome (or,
            # when nothing was looked up, no team line at all).
            try:
                self._update_memory_banner()
            except Exception:  # noqa: BLE001 — the banner is only a hint
                logger.debug("memory banner not refreshed", exc_info=True)

    async def _lookup_team_shared(
        self, instance: Optional[Dict[str, Any]], prompt: str, single: bool,
    ) -> Dict[str, Any]:
        # Nothing of an earlier turn survives: every early return below
        # leaves the banner with no team line.
        stored = getattr(self, "_team_lookups", None)
        if stored is None:
            stored = self._team_lookups = {}
        stored.clear()

        tools = getattr(self.app, "servonaut_tools", None)
        lookup_service = getattr(tools, "shared_memory_lookup", None)
        if lookup_service is None:
            return {}
        gate = self._memory_gate(instance, prompt, ask=False)
        if gate is None:
            return {}
        config_memory, _memory_service, scopes = gate
        from servonaut.services.memory.memory_consent import MemoryScope, memory_scope

        if memory_scope(self.app.config_manager.get(), self._destination_key()) is not MemoryScope.FULL:
            # Teammates' memory needs the current consent wording.
            return {}
        enabled = getattr(config_memory, "team_memory_ai_context_enabled", None)
        if not getattr(config_memory, "enabled", True) or not callable(enabled) or not enabled():
            return {}

        from servonaut.screens._demo_resolve import connection_instance, team_rows

        # A team may share a server without listing it as a shared server
        # (a memory grant for the server's own id). The grant listings come
        # from what the reader already holds; a missing or stale set is
        # refreshed in the background and never waited for. So the first
        # turn of a session uses grant-only shares only when a listing is
        # already held (a Fleet Memory or Memory screen visit fetched it),
        # and the turns after the refresh finishes use them. A signed-out
        # user, a plan without team memory and a user in no team wait for
        # nothing: no request is made, or one runs behind the turn.
        lookup_service.refresh_grants_soon()
        listed_rows = team_rows(self.app)
        if not listed_rows and not lookup_service.has_grant_listings():
            return {}
        if single:
            if not instance:
                return {}
            from servonaut.services.ai_memory_injector import InstanceScope
            scopes = [InstanceScope(
                id=str(instance.get("id") or ""),
                name=str(instance.get("name") or ""),
                provider=instance_provider(instance),
            )]

        listed = [instance] if instance else []
        listed += list(getattr(self.app, "instances", None) or [])
        by_id = {str(r.get("id") or ""): r for r in reversed(listed) if isinstance(r, dict)}
        targets = [
            connection_instance(self.app, by_id[scope.id])
            for scope in scopes if scope.id in by_id
        ]
        kept = [scope for scope in scopes if scope.id in by_id]
        if not targets:
            return {}

        # The rows the app lists now (refreshed with the fleet), never an
        # older copy kept elsewhere: a share added during the session counts.
        found = await self._await_team_lookup(lookup_service, targets, rows=list(listed_rows))
        if found is None:
            return {}

        from servonaut.services.ai_memory_injector import team_memory_selectable
        from servonaut.services.memory.shared_lookup import SharedLookup, SharedState

        results: Dict[str, Any] = {}
        for scope, lookup in zip(kept, found):
            # The banner says teammates' memory is used only when some of it
            # can go into this prompt.
            used = (
                lookup.state is SharedState.AVAILABLE and lookup.shared is not None
                and team_memory_selectable(lookup.shared, prompt)
            )
            state = lookup.state
            if lookup.state is SharedState.AVAILABLE and not used:
                state = SharedState.NONE
            # Only what the banner needs is kept: never the teammates' modules.
            stored[scope.id] = SharedLookup(
                state=state, lock_reason=lookup.lock_reason,
                teams=lookup.teams if state is not SharedState.NONE else (),
                private_matches=lookup.private_matches if used else (),
                withheld=lookup.withheld,
            )
            if used:
                results[scope.id] = lookup.shared
        if instance and instance.get("id") and found:
            # The explicit server is the first scope; the row the banner
            # looks up may be a team's copy of it under another id.
            stored[str(instance["id"])] = stored.get(kept[0].id)
        return results

    async def _await_team_lookup(
        self, lookup_service: Any, targets: List[Any], rows: Optional[List[Any]] = None,
    ) -> Optional[List[Any]]:
        """The lookup's answers, or ``None`` when it did not finish in time.

        Shows "Reading team memory…" in the thinking indicator only when the
        lookup is really waiting on something, and puts the indicator's
        usual text back whatever the outcome.
        """
        timeout = float(lookup_service.context_timeout)
        # Without team rows the lookup reads no server list (nothing to wait
        # for) and never waits for a listing refresh.
        task = asyncio.ensure_future(lookup_service.for_servers(
            targets, timeout=timeout, rows=rows, wait_for_grants=False,
        ))
        changed = False
        try:
            done, _ = await asyncio.wait({task}, timeout=_TEAM_STATUS_DELAY_SECONDS)
            if not done:
                changed = True
                self._update_thinking_status(tr("Reading team memory…"))
                # for_servers is bounded by *timeout* itself; this is a hard
                # stop in case a stand-in lookup is not.
                await asyncio.wait({task}, timeout=timeout + 1.0)
            return task.result() if task.done() else None
        finally:
            if not task.done():
                task.cancel()
            if changed:
                self._update_thinking_status(_DEFAULT_THINKING_TEXT)

    async def _settle_memory_consent(self, instance: Optional[Dict[str, Any]], prompt: str) -> None:
        """Ask about memory in chats before the turn is sent, and wait for the answer.

        Asked when this turn would carry server memory and one of these holds:
        nothing was decided yet (the first-run dialog); an earlier wording was
        accepted (the updated-wording dialog, asked once); or the current
        wording was accepted for another destination than this chat's (the
        dialog worded for this one, asked once). The turn waits, so no other
        dialog (a tool approval) can open above it. Allow makes this turn use
        the current scope for this destination; Deny sends none (first run:
        anywhere; another destination: there); Keep the earlier scope keeps
        it; Esc decides nothing and this turn goes out with what was agreed
        before (asked again next time).
        """
        from servonaut.services.memory.memory_consent import consent_question

        try:
            config = self.app.config_manager.get()
        except Exception:  # noqa: BLE001 — no config, nothing to ask
            return
        destination = self._destination_key()
        kind = consent_question(config, destination)
        if not kind:
            return
        if not self._consent_scopes(instance, prompt):
            return
        if getattr(self, "_consent_modal_open", False):
            return
        from servonaut.screens.memory_consent_modal import MemoryInjectionConsentModal

        self._consent_modal_open = True
        try:
            answer = await self._ask_consent(MemoryInjectionConsentModal(
                update=kind == "update", destination=self._memory_destination(),
            ))
        except Exception as exc:  # noqa: BLE001 — the turn goes on with what was agreed
            logger.warning("Consent dialog not shown (%s)", type(exc).__name__)
            return
        finally:
            self._consent_modal_open = False
        self._record_consent_answer(answer, kind, destination)

    def _destination_key(self) -> str:
        """This chat's destination as consent records it (``"servonaut"`` or a provider).

        An own-key turn goes to the configured provider, so it is read the way
        the chat service reads it (``memory_consent.own_key_destination``).
        """
        from servonaut.services.memory.memory_consent import SERVONAUT, own_key_destination

        try:
            if self._active_provider_name() == SERVONAUT:
                return SERVONAUT
            return own_key_destination(self.app.config_manager.get())
        except Exception:  # noqa: BLE001 — unknown: the hosted chat
            return SERVONAUT

    async def _ask_consent(self, modal: Any) -> Optional[str]:
        """Show the consent *modal* and wait for its answer, never for ever.

        The wait ends with ``None`` (nothing decided, asked again next time)
        when ``ai_provider.tool_confirm_timeout_seconds`` pass (the dialog is
        then closed) or when the dialog left the screen without an answer
        (closed by navigation). A cancelled turn closes the dialog too.
        """
        loop = asyncio.get_running_loop()
        answered: "asyncio.Future[Optional[str]]" = loop.create_future()

        def done(answer: Optional[str]) -> None:
            if not answered.done():
                answered.set_result(answer)

        self.app.push_screen(modal, done)
        deadline = loop.time() + self._tool_confirm_seconds()
        seen = False
        try:
            while not answered.done():
                await asyncio.wait({answered}, timeout=0.25)
                if answered.done():
                    break
                showing = modal in getattr(self.app, "screen_stack", [modal])
                if seen and not showing:
                    # Answered, with the callback not run yet, or closed by
                    # navigation without an answer (None).
                    answer = getattr(modal, "answer", None)
                    return answer if isinstance(answer, str) else None
                seen = seen or showing
                if loop.time() >= deadline:
                    _close_if_shown(self.app, modal)
                    self.app.notify(
                        tr(
                            "No answer about server memory: this turn went out with "
                            "what you agreed to before. You are asked again next time."
                        ),
                        markup=False,
                    )
                    return None
            return answered.result()
        except asyncio.CancelledError:
            _close_if_shown(self.app, modal)
            raise

    def _memory_destination(self) -> str:
        """Who this chat sends memory to: Servonaut AI, or the user's own provider."""
        from servonaut.services.memory.memory_consent import destination_label

        # The same source as the consent check (_destination_key): any other
        # provider is the user's own, named, never given the hosted wording.
        return destination_label(self._destination_key())

    def _consent_scopes(self, instance: Optional[Dict[str, Any]], prompt: str) -> List[Any]:
        """The servers whose memory this turn would carry (empty: nothing to ask)."""
        memory_service = getattr(self.app, "memory_service", None)
        try:
            config_memory = getattr(self.app.config_manager.get(), "memory", None)
        except Exception:  # noqa: BLE001
            return []
        if memory_service is None or config_memory is None:
            return []
        from servonaut.services.ai_memory_injector import resolve_instance_scope
        from servonaut.services.memory.team_fold import memory_fleet_rows, own_row_for

        if instance:
            instance = own_row_for(self.app, instance) or instance
        return resolve_instance_scope(
            prompt=prompt, explicit=[instance] if instance else [],
            candidate_instances=memory_fleet_rows(self.app),
        )

    def _record_consent_answer(
        self, answer: Optional[str], kind: str = "first_run", destination: str = "servonaut",
    ) -> None:
        """Save what the consent dialog answered (Esc saves nothing).

        *kind* is ``"first_run"``, ``"update"`` (an earlier wording was
        accepted) or ``"destination"`` (accepted for another destination).
        An Allow records the current wording for *destination* only.
        """
        from servonaut.services.memory.memory_consent import (
            accepted_fields, declined_destination_fields,
        )

        if answer not in ("allowed", "denied"):
            return
        try:
            config = self.app.config_manager.get()
        except Exception:  # noqa: BLE001
            config = None
        name = self._memory_destination()
        if answer == "allowed":
            fields = accepted_fields(config, destination)
            message = (
                tr("Chats with {provider} include your notes and teammates' memory.", provider=name)
                if kind != "first_run"
                else tr("Memory injection: enabled for chats with {provider}.", provider=name)
            )
        elif kind == "update":
            fields = declined_destination_fields(config, destination)
            kept = tr(
                "Chats with {provider} keep sending probed facts and findings only.",
                provider=name,
            )
            message = f"{kept} {_INCLUDE_LATER}"
        elif kind == "destination":
            fields = declined_destination_fields(config, destination)
            kept = tr("Server memory stays out of chats with {provider}.", provider=name)
            message = f"{kept} {_INCLUDE_LATER}"
        else:
            fields = {"chat_inject_server_memory_decision": "denied",
                      "chat_inject_server_memory": False}
            message = tr("Memory injection: disabled. Change in Settings → AI chat any time.")
        try:
            self.app.config_manager.update(**fields)
            self.app.notify(message, markup=False)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to persist consent decision: %s", exc)

    async def _servonaut_consume_stream(
        self,
        provider: Any,
        body_kwargs: Dict[str, Any],
    ):
        """Open the SSE stream and yield events.

        Wrapping the provider call in its own helper keeps
        :meth:`_do_send_servonaut` short (C1) and gives test code a
        single seam to mock — patch this method, not the underlying
        provider, when exercising the orchestrator.

        ``split_turns`` is on because the panel runs each ``tool_call`` and
        posts its result before it reads the next event, which is what lets
        the service pause the turn while tools run.
        """
        async for event in provider.stream_chat(
            body_kwargs["messages"],
            system_prompt=body_kwargs["system_prompt"],
            config=body_kwargs["config"],
            conversation_id=body_kwargs["conversation_id"],
            context=body_kwargs["context"],
            allow_tools=body_kwargs["allow_tools"],
            split_turns=True,
        ):
            yield event

    async def _servonaut_handle_event(
        self,
        event: Dict[str, Any],
        accumulated: str,
    ) -> str:
        """Dispatch one streamed event; return the (possibly mutated)
        accumulated assistant text.

        Splitting this out of the orchestrator keeps the per-event
        decisions testable in isolation (C1).
        """
        etype = event.get("event")
        data = event.get("data") or {}
        if etype == "conversation":
            # Server emits this as the FIRST SSE frame of every
            # /api/ai/chat stream so the CLI learns the conversation_id
            # before any tool_call arrives. Without it, a turn whose
            # first model output is a tool_call would POST
            # /api/ai/chat/tool-result with an empty conversation_id and
            # 404. Older server builds don't emit this event — the
            # existing ``usage`` path below still captures the id as a
            # fallback.
            conv_id = data.get("conversation_id")
            if conv_id:
                self._remote_conversation_id = str(conv_id)
                # Pair the local session with the remote conversation
                # row so the unified history view can show "uploaded"
                # and the Local-tab paired delete can drop the remote
                # row too. Persist via save_session so the link
                # survives a process restart.
                if self._session is not None:
                    self._session.remote_conversation_id = str(conv_id)  # type: ignore[union-attr]
                    chat_service = self._get_chat_service()
                    if chat_service is not None:
                        try:
                            chat_service.save_session(self._session)
                        except Exception:
                            logger.debug(
                                "Failed to persist remote_conversation_id "
                                "on local session",
                                exc_info=True,
                            )
                logger.info(
                    "ai conversation event: conversation_id=%s", conv_id,
                )
            else:
                logger.warning(
                    "ai conversation event missing conversation_id: %r",
                    data,
                )
        elif etype == "token":
            delta = str(data.get("text") or "")
            accumulated += delta
            # Demo-mode: always scrub a DISPLAY COPY on every token;
            # `accumulated` (the raw text) is kept intact so that
            # _finalise_servonaut_turn persists the original content to disk.
            # Redaction is display-only: _refresh_messages applies it again
            # at render time over the full stored message. The fleet's known
            # identifiers are cached by the app, so a token costs a string
            # scan, not a rebuild.
            display_accumulated = self._redacted(accumulated)
            # Live-update the thinking bubble with the running text so
            # the user sees streaming output without re-render.
            # ``_update_thinking_status`` shows its argument literally.
            self._update_thinking_status(display_accumulated or tr("Thinking..."))
            # Streaming speech: sentences completed by this delta start
            # (or extend) the turn's spoken utterance. After the display
            # update so the render never waits on the first-sentence
            # availability probe.
            await self._stream_speech_feed(delta)
        elif etype == "tool_call":
            await self._handle_streamed_tool_call(data)
        elif etype == "tool_result":
            # Server-executed tool result — render as a soft collapsed
            # row in messages.
            logger.info(
                "ai tool_result received: call=%s status=%s bytes=%s",
                data.get("tool_call_id"), data.get("status"),
                data.get("bytes"),
            )
            self._render_tool_result_row(data)
        elif etype == "usage":
            self._consume_usage_event(data)
        elif etype == "info":
            code = data.get("code", "info")
            message = data.get("message") or code
            details = data.get("details") if isinstance(data.get("details"), dict) else {}
            from servonaut.services.ai_error_handler import (
                is_spend_refusal_reason,
                spend_refusal_message,
            )

            if is_spend_refusal_reason(code):
                refusal_message = spend_refusal_message(message, details)
                if details.get("topup_helps") is True:
                    from servonaut.services.ai_error_handler import is_valid_billing_topup_url

                    billing_url = details.get("topup_url")
                    self._push_topup_modal(
                        reason=refusal_message,
                        billing_url=billing_url if is_valid_billing_topup_url(billing_url) else "",
                    )
                else:
                    self.app.notify(
                        refusal_message, severity="warning", timeout=4, markup=False,
                    )
                return accumulated
            # A1 — server-controlled ``code`` and ``message`` flow
            # straight into a notify. ``markup=False`` keeps brackets
            # literal.
            self.app.notify(
                f"{code}: {message}",
                severity="warning",
                timeout=4,
                markup=False,
            )
        elif etype == "done":
            pass  # caller breaks out of the loop
        else:
            logger.debug("Unhandled SSE event %r", etype)
        return accumulated

    def _finalise_servonaut_turn(
        self,
        chat_service: Any,
        accumulated: str,
    ) -> None:
        """Append the final assistant message + persist + refresh display."""
        from servonaut.services.chat_service import ChatMessage, is_unnamed_title

        stripped = accumulated.strip()
        if stripped:
            final_text = stripped
        elif self._turn_tool_calls > 0:
            # Server emitted tool_call(s) but produced no continuation
            # tokens — the model didn't summarise the tool output. The
            # tool_result rows above show what each tool returned; this
            # bubble just acknowledges the model went silent so the
            # user isn't confused by an empty assistant message.
            final_text = (
                f"(model ran {self._turn_tool_calls} tool"  # not-ui: stored message
                f"{'s' if self._turn_tool_calls != 1 else ''} but didn't "  # not-ui: stored message
                "summarise — see tool output above)"
            )
            logger.info(
                "Servonaut turn finished with empty text after %d tool call(s); "
                "rendering tool-only fallback bubble",
                self._turn_tool_calls,
            )
        else:
            final_text = "(no response)"  # not-ui: stored message
            logger.info(
                "Servonaut turn finished with empty text and zero tool calls — "
                "stream closed without emitting any tokens",
            )
        self._session.messages.append(  # type: ignore[union-attr]
            ChatMessage(
                role="assistant", content=final_text, provider="servonaut",
            )
        )

        # Auto-title from first user message (mirrors chat_service).
        if (
            is_unnamed_title(self._session.title)  # type: ignore[union-attr]
            and len(self._session.messages) >= 2  # type: ignore[union-attr]
        ):
            first_msg = self._session.messages[0].content  # type: ignore[union-attr]
            self._session.title = first_msg[:50] + (  # type: ignore[union-attr]
                "..." if len(first_msg) > 50 else ""
            )

        try:
            chat_service.save_session(self._session)
        except Exception:
            logger.debug("save_session failed", exc_info=True)

        self._hide_thinking()
        self._thinking = False
        self._refresh_messages()

        # Streaming speech first: when the turn's session already spoke
        # (or is speaking) the reply, speaking the final text again would
        # repeat the reply. Otherwise fall back to the final-reply path;
        # the ``stripped`` gate keeps the "(no response)" and tool-only
        # fallback bubbles silent (and error paths never reach this
        # method at all).
        streamed, owns_edge = self._finish_turn_speech()
        if not streamed and stripped:
            owns_edge = self._maybe_speak_reply(stripped)
        # Conversation loop: a turn whose speech does not own the
        # SPEAKING -> LISTENING edge resumes listening now — that covers
        # both the unspoken turn AND a streamed session that an interrupt
        # already retired (its completion has fired and can never fire
        # again; ``reply_finished`` is a strict no-op unless the loop is
        # in THINKING, so this can never reopen the mic under playback).
        # A live speech owner (utterance session or speak worker) keeps
        # the edge for its completion callback.
        self._notify_convo_reply_done(bool(owns_edge))

        # T10 watcher — a successful turn proves the upstream is healthy
        # right now, so any failures inside the trailing 60s window are
        # historical noise. Clearing prevents the fallback modal from
        # firing on a single new failure that's only paired with stale
        # entries.
        if self._upstream_failures:
            self._upstream_failures.clear()

    async def _handle_streamed_tool_call(self, data: Dict[str, Any]) -> None:
        """Drive the AI tool-bridge for a single ``tool_call`` SSE event.

        Pushes the right confirm modal (single y/n vs typed RUN) based
        on ``guard_level``, awaits the user's choice, then runs the
        tool via ``app.ai_tool_bridge`` and POSTs the result back.
        """
        bridge = getattr(self.app, "ai_tool_bridge", None)
        if bridge is None:
            self.app.notify(tr("AI tool bridge not available."), severity="error")
            return

        from servonaut.services.ai_tool_bridge import ToolCall, ToolResult

        self._turn_tool_calls += 1

        # Extract args, tolerating known provider-wrapper variants.
        # Per backend contract (ToolCallEvent::payload), args is a flat dict
        # at data["args"]. We tolerate:
        #   - JSON-encoded string (older providers): json.loads it
        #   - Anthropic-style wrapped {"input": {...}}: unwrap input
        # If anything goes wrong, fall back to {} (relay rejects with a
        # readable error rather than the bridge silently dropping the call).
        raw_args = data.get("args")
        parsed_args: Dict[str, Any] = {}
        if isinstance(raw_args, dict):
            # Anthropic-style wrap unwrap; otherwise pass through.
            if "input" in raw_args and isinstance(raw_args["input"], dict) and len(raw_args) == 1:
                parsed_args = dict(raw_args["input"])
            else:
                parsed_args = dict(raw_args)
        elif isinstance(raw_args, str) and raw_args.strip():
            try:
                decoded = json.loads(raw_args)
                if isinstance(decoded, dict):
                    parsed_args = decoded
            except (json.JSONDecodeError, TypeError):
                logger.warning(
                    "tool_call args was a non-JSON string for tool=%s call=%s",
                    data.get("tool"), data.get("tool_call_id"),
                )
        tool = str(data.get("tool") or "")
        if tool == "hetzner_create_server":
            # The hosted bridge rejects local confirmation arguments.
            logger.debug("Hetzner server creation argument count=%d", len(parsed_args))
        else:
            logger.debug(
                "tool_call raw args type=%s value=%r → parsed=%r",
                type(raw_args).__name__, raw_args, parsed_args,
            )

        call = ToolCall(
            tool_call_id=str(data.get("tool_call_id") or ""),
            tool=tool,
            args=parsed_args,
            guard_level=str(data.get("guard_level") or "standard"),  # type: ignore[arg-type]
            # As sent ("" when absent) so audit rows don't record our default.
            server_guard_level=str(data.get("guard_level") or ""),
            conversation_id=self._remote_conversation_id or "",
            respond_by=_respond_by(data.get("respond_by")),
        )

        self._remember_tool_name(call.tool_call_id, call.tool)

        # INFO-level so users running without --debug can see the flow.
        # Args may carry user data; log only the tool name and ids.
        logger.info(
            "ai tool_call received: tool=%s tool_call_id=%s guard=%s conv=%s",
            call.tool, call.tool_call_id, call.guard_level,
            call.conversation_id or "<empty>",
        )
        if not call.conversation_id:
            logger.warning(
                "tool_call %s arrived before conversation_id was set — POST "
                "to /api/ai/chat/tool-result will be rejected with "
                "validation_failed (empty conversation_id)",
                call.tool_call_id,
            )

        try:
            result = await bridge.handle_tool_call(call)
        except Exception as exc:  # noqa: BLE001
            # C4 — bridge raised before producing a ToolResult. The server's
            # turn stays open until we POST a tool-result back, so synthesise
            # a status="error" envelope and post it before we return. Without
            # this, a single bridge bug could hang every chat that issued a
            # tool_call.
            logger.exception("AIToolBridge.handle_tool_call raised")
            error_message = f"Tool execution failed: {exc}"  # not-ui: also sent to the AI model
            # A1 — exc message is server/runtime-controlled. markup=False.
            self.app.notify(
                error_message, severity="error", markup=False,
            )
            try:
                synthetic = ToolResult(
                    tool_call_id=call.tool_call_id,
                    conversation_id=call.conversation_id,
                    status="error",
                    result=error_message,
                    error=str(exc),
                    bytes=len(error_message.encode("utf-8")),
                )
                await bridge.post_tool_result(synthetic)
            except Exception:  # noqa: BLE001
                logger.exception(
                    "Failed to post synthetic error tool_result for %s",
                    call.tool_call_id,
                )
            return

        # If the bridge couldn't dispatch the tool (unmapped name or
        # missing collaborator), surface a soft note to the user AND a
        # tool_result row to the chat log so the conversation has a
        # record of what happened. The server may also miss its row
        # update in this case (404 swallowed in post_tool_result), but
        # the model still gets the tool_result via the SSE stream the
        # next time it hits the server, OR times out gracefully.
        if getattr(result, "skipped", False):
            # A1 — call.tool is server-controlled. markup=False keeps
            # brackets literal.
            self.app.notify(
                tr("Skipped tool: {tool} — not available in this CLI build.", tool=call.tool),
                severity="warning",
                markup=False,
                timeout=5,
            )
            self._render_tool_skipped_row(call.tool, result.error or "")

        try:
            await bridge.post_tool_result(result)
        except Exception as exc:  # noqa: BLE001
            logger.exception("post_tool_result failed")
            # A1 — exc message can carry server-controlled markup.
            self.app.notify(
                tr("Posting tool result failed: {error}", error=exc),
                severity="error",
                markup=False,
            )

    def _render_tool_result_row(self, data: Dict[str, Any]) -> None:
        """Append a tool-result row to the message scroll for visual context.

        Shows the tool's truncated output (``result_summary`` from the
        server's ``ToolResultEvent``) so the user sees what the tool
        returned even when the model doesn't generate follow-up text.
        Without this, a server that emits a ``tool_result`` and then
        ``done`` (no continuation tokens) leaves the user staring at
        an empty "(no response)" assistant bubble despite the tool
        having succeeded.
        """
        tool_id = str(data.get("tool_call_id", ""))
        status = str(data.get("status", "ok"))
        result_summary = data.get("result_summary")
        try:
            container = self.query_one("#chat-messages", VerticalScroll)
        except Exception:
            return

        body = ""
        if isinstance(result_summary, str) and result_summary.strip():
            # Demo mode: scrub tool output so IPs / ARNs / secrets are never
            # visible on screen. The widget may render before it is fully
            # mounted, when `app` does not expose the demo-mode attributes.
            try:
                body = self._redacted(result_summary.strip())
            except Exception:
                body = result_summary.strip()

        tool = self._tool_name_for(tool_id)
        ran_without_asking = getattr(self._tool_bridge(), "ran_without_asking", None)
        allowed = callable(ran_without_asking) and ran_without_asking(tool_id) is True
        widget = tool_result_widget(tool, tool_id, status, body, allowed_for_chat=allowed)
        container.mount(widget)
        # Tool-result rows can be quite tall (multi-line summary). Pin
        # the viewport to the bottom so the user sees the latest tool
        # output. ``_follow_tail`` respects manual scroll-up.
        self.call_after_refresh(self._follow_tail)
        # Persist if the user opted to keep tool results in local history.
        # Default True (debug-friendly); toggle off in Settings to drop.
        row: Dict[str, Any] = {
            "kind": "result", "tool_call_id": tool_id, "status": status, "body": body,
        }
        if tool:
            row["tool"] = tool
        if allowed:
            row["allowed_for_chat"] = True
        self._maybe_persist_tool_message(row)

    def _remember_tool_name(self, tool_call_id: str, tool: str) -> None:
        """Note which tool a call runs, so its result row can name it.

        The service's result event carries only the call's id. Kept for the
        last calls only; a result whose call is not known shows the id.
        """
        names = getattr(self, "_tool_names", None)
        if names is None:
            names = self._tool_names = {}
        if tool_call_id and tool:
            names[tool_call_id] = tool
            while len(names) > _MAX_REMEMBERED_TOOL_NAMES:
                names.pop(next(iter(names)))

    def _tool_name_for(self, tool_call_id: str) -> str:
        return (getattr(self, "_tool_names", None) or {}).get(tool_call_id, "")

    def _end_tool_allowances(self) -> None:
        """A new or another chat: "Allow all for this chat" no longer applies."""
        end = getattr(self._tool_bridge(), "end_allow_all", None)
        if callable(end):
            end()

    def _tool_bridge(self) -> Any:
        """The app's Servonaut AI tool bridge, or ``None`` (none yet, or no app)."""
        try:
            return getattr(self.app, "ai_tool_bridge", None)
        except Exception:  # noqa: BLE001 — a panel outside a running app
            return None

    def _render_tool_skipped_row(self, tool_name: str, reason: str) -> None:
        """Append a soft-skip row for tools the bridge couldn't dispatch.

        Distinct from ``_render_tool_result_row`` so the user can tell at
        a glance "this didn't run" vs "this ran with status X". The tool name
        and reason are server-controlled and are shown literally.
        """
        try:
            container = self.query_one("#chat-messages", VerticalScroll)
        except Exception:
            return
        # Demo mode: reason comes from result.error which may carry bridge
        # error details (paths, IPs). Scrub it before display.
        raw_reason = reason
        try:
            raw_reason = self._redacted(raw_reason)
        except Exception:
            pass
        widget = Static(
            self._tool_skipped_content(tool_name, raw_reason),
            classes="chat-message-tool",
        )
        container.mount(widget)
        self.call_after_refresh(self._follow_tail)
        self._maybe_persist_tool_message(
            {"kind": "skipped", "tool": tool_name or "?", "reason": raw_reason}
        )

    def _maybe_persist_tool_message(self, row: Dict[str, str]) -> None:
        """Append a ``role="tool"`` ChatMessage when the user opted in.

        Toggled by ``config.chat_keep_tool_results`` (default True).
        Stores the row's plain fields as JSON, never markup; the reload path
        builds the styled content from them. Defensive at every step:
        unmounted-test-panel callers (no .app, no _session) and a
        missing config field all early-return cleanly.
        """
        try:
            cfg = self.app.config_manager.get()
        except Exception:
            return
        if not getattr(cfg, "chat_keep_tool_results", True):
            return
        session = getattr(self, "_session", None)
        if session is None:
            return
        try:
            from servonaut.services.chat_service import ChatMessage
            session.messages.append(  # type: ignore[union-attr]
                ChatMessage(
                    role="tool",
                    # Every "[" is written as a JSON escape: a release without this
                    # format reads stored rows as markup and must find no tags.
                    content=json.dumps(row).replace("[", "\\u005b"),
                    provider="servonaut",
                )
            )
            chat_service = self._get_chat_service()
            if chat_service is not None:
                chat_service.save_session(session)
        except Exception:
            logger.debug("Failed to persist tool message", exc_info=True)

    def _consume_usage_event(self, data: Dict[str, Any]) -> None:
        """Update quota / fallback / cap state from a streamed ``usage`` event."""
        # Token totals — accumulate into the existing counters.
        try:
            in_t = int(data.get("input_tokens") or 0)
            out_t = int(data.get("output_tokens") or 0)
            self._total_tokens += (in_t + out_t)
        except (TypeError, ValueError):
            pass
        model = data.get("model")
        if isinstance(model, str) and model:
            self._model = model
        # A hosted balance is separate from BYOK accounting. The old vendor
        # badge is intentionally no longer rendered.
        self._last_fallback_used = False
        quota_block = data.get("quota")
        if isinstance(quota_block, dict):
            self._last_soft_capped = bool(quota_block.get("soft_capped", False))
            self._last_hard_capped = bool(quota_block.get("hard_capped", False))
            # Persist the fresh quota onto the AuthToken so the footer
            # picks it up on the next render. We only update the
            # ``quota`` slice; other entitlement fields are unchanged.
            auth = getattr(self.app, "auth_service", None)
            if auth is not None:
                token = getattr(auth, "_token", None)
                if token is not None:
                    ents = dict(getattr(token, "entitlements", None) or {})
                    ents["quota"] = quota_block
                    token.entitlements = ents
        balance_block = data.get("balance")
        debit = data.get("debit_micros")
        if isinstance(debit, int) and not isinstance(debit, bool) and debit >= 0:
            from servonaut.services.ai_balance import safe_terminal_text

            self._last_debit_micros = debit
            self._last_debit_display = safe_terminal_text(data.get("debit_display")) or None
        else:
            ChatPanel._clear_last_turn_debit(self)
        from servonaut.services.ai_balance import cache_hosted_balance

        cache_hosted_balance(
            getattr(self.app, "auth_service", None), balance_block, debit,
        )

        conv_id = data.get("conversation_id")
        if isinstance(conv_id, str) and conv_id:
            self._remote_conversation_id = conv_id

        self._update_stats()

    def _handle_stream_error(self, exc: BaseException, accumulated: str) -> None:
        """Route a streaming error through :func:`map_error_to_action`."""
        from servonaut.services.ai_error_handler import (
            UserFacingAction,
            map_error_to_action,
        )
        from servonaut.services.ai_sse import SSEStreamDead, SSEStreamError
        from servonaut.services.api_client import APIError

        if not isinstance(exc, (APIError, SSEStreamError, SSEStreamDead)):
            logger.exception("Unhandled exception in Servonaut stream")
            # A1 — exc may carry server-controlled markup. markup=False.
            self.app.notify(
                tr("Stream failed: {error}", error=exc), severity="error", markup=False,
            )
            return

        payload = map_error_to_action(exc)
        from servonaut.services.ai_balance import cache_hosted_balance

        if cache_hosted_balance(
            getattr(self.app, "auth_service", None),
            payload.details.get("balance"),
            None,
        ):
            self._update_stats()

        # T10 watcher — count upstream_unavailable + heartbeat-deads.
        if payload.code == "upstream_unavailable":
            self._record_upstream_failure()
            self._maybe_offer_fallback()

        action = payload.action

        # A1 — `payload.user_message` is sourced from the server error
        # envelope (APIError.message / SSEStreamError.message). Pass
        # ``markup=False`` to every notify path that carries it so a
        # malicious server cannot inject Rich markup (e.g. a clickable
        # ``[link=evil]`` href) into the toast.
        if action in {UserFacingAction.MODAL_QUOTA_EXHAUSTED, UserFacingAction.MODAL_BUDGET_EXHAUSTED}:
            if payload.details.get("topup_helps") is True:
                self._push_topup_modal(
                    reason=payload.user_message,
                    billing_url=payload.topup_url or "",
                )
            else:
                self.app.notify(payload.user_message, severity="warning", markup=False)
        elif action == UserFacingAction.MODAL_UPGRADE_REQUIRED:
            # Refresh entitlements first per plan §T5 entitlement_required
            # ("trigger refresh_entitlements first to handle plan staleness").
            auth = getattr(self.app, "auth_service", None)
            if auth is not None and payload.code == "entitlement_required":
                self.run_worker(
                    auth.fetch_entitlements(),
                    name="ai_refresh_entitlements_post_error",
                    group="ai_chat",
                )
            self.app.notify(
                payload.user_message,
                severity="warning",
                markup=False,
            )
        elif action == UserFacingAction.CLIENT_UPDATE_REQUIRED:
            self._set_banner(
                f"[$text-warning]{escape_markup(payload.user_message)}[/$text-warning]"
            )
            self.app.notify(
                payload.user_message,
                severity="warning",
                timeout=12,
                markup=False,
            )
        elif action == UserFacingAction.BANNER_FEATURE_OFF:
            self._set_banner(
                f"[$text-warning]{escape_markup(payload.user_message)}[/$text-warning]"
            )
        elif action == UserFacingAction.BANNER_UPSTREAM_FLAKY:
            self._set_banner(
                f"[$text-warning]{escape_markup(payload.user_message)}[/$text-warning]"
            )
        elif action == UserFacingAction.TOAST_WARNING:
            self.app.notify(
                payload.user_message,
                severity="warning",
                markup=False,
            )
        elif action == UserFacingAction.LOG_ONLY:
            logger.warning(
                "AI %s: %s (details=%r)",
                payload.code, payload.user_message, payload.details,
            )
            self.app.notify(
                payload.user_message, severity="warning", markup=False,
            )
        else:
            self.app.notify(
                payload.user_message, severity="error", markup=False,
            )

    def _open_billing_topup(self, url: str) -> None:
        """Open an already validated first-party billing route for this refusal."""
        import webbrowser

        try:
            opened = bool(webbrowser.open(url))
        except Exception:  # noqa: BLE001
            opened = False
        if opened:
            self.app.notify(
                tr("Opening billing in your browser."), severity="information", markup=False,
            )
        else:
            self.app.notify(
                tr("Open billing in your browser: {url}", url=url),
                severity="warning", markup=False,
            )

    def _push_topup_modal(self, *, reason: str, billing_url: str = "") -> None:
        """Load current server inventory before showing the top-up picker."""
        from servonaut.services.ai_error_handler import is_valid_billing_topup_url

        safe_billing_url = billing_url if is_valid_billing_topup_url(billing_url) else ""
        self.run_worker(
            self._load_topup_modal(reason, safe_billing_url),
            name="ai_topup_inventory",
            group="ai_chat",
        )

    async def _load_topup_modal(self, reason: str, billing_url: str = "") -> None:
        """Fetch dynamic inventory; stale local keys are never offered."""
        from servonaut.screens.ai_topup_modal import AITopUpModal

        provider = getattr(self.app, "servonaut_provider", None)
        if provider is None:
            self.app.notify(tr("Servonaut AI not initialised."), severity="error", markup=False)
            return
        try:
            packs = await provider.topup_packs()
        except Exception as exc:  # noqa: BLE001
            from servonaut.services.ai_balance import safe_terminal_text

            detail = safe_terminal_text(str(exc))
            if not billing_url:
                self.app.notify(
                    tr("Could not load top-up packs: {error}", error=detail)
                    if detail else tr("Could not load top-up packs: request failed"),
                    severity="error",
                    markup=False,
                )
                return
            logger.warning("Could not load top-up packs; retaining billing action")
            packs = []
        if not packs and not billing_url:
            self.app.notify(
                tr("No top-up packs are currently available."), severity="warning", markup=False,
            )
            return

        def _on_pack(selection: Optional[str]) -> None:
            if not selection:
                return
            if selection == AITopUpModal.BILLING_ACTION:
                self._open_billing_topup(billing_url)
                return
            self.run_worker(
                self._do_topup_checkout(selection),
                name="ai_topup_checkout",
                group="ai_chat",
            )

        try:
            self.app.push_screen(
                AITopUpModal(
                    reason=reason,
                    packs=packs,
                    show_billing_action=bool(billing_url),
                ),
                _on_pack,
            )
        except Exception:
            logger.exception("Failed to push AITopUpModal")

    async def _do_topup_checkout(self, pack: str) -> None:
        """Worker: open the Stripe Checkout URL and schedule entitlements refresh.

        A4 — validates the URL is a Stripe-hosted checkout origin before
        auto-launching the browser. A mismatch logs a warning and shows
        the URL for manual copy-paste rather than potentially redirecting
        to a phishing page.
        """
        from servonaut.services.ai_providers.servonaut_provider import (
            is_valid_stripe_checkout_url,
        )

        provider = getattr(self.app, "servonaut_provider", None)
        if provider is None:
            # A1/A5 — message contains no server-controlled data, but
            # use markup=False uniformly so behaviour is predictable.
            self.app.notify(
                tr("Servonaut AI not initialised."), severity="error", markup=False,
            )
            return
        try:
            url = await provider.topup_checkout(pack)
        except Exception as exc:  # noqa: BLE001
            from servonaut.services.ai_balance import safe_terminal_text

            detail = safe_terminal_text(str(exc))
            self.app.notify(
                tr("Top-up failed: {error}", error=detail)
                if detail else tr("Top-up failed: checkout request failed"),
                severity="error", markup=False,
            )
            return

        # A4 — validate the URL structurally before any browser hand-off.
        if not is_valid_stripe_checkout_url(url):
            logger.warning("Top-up checkout returned an invalid Stripe URL")
            self.app.notify(
                tr("Top-up checkout returned an invalid Stripe checkout URL."),
                severity="warning",
                markup=False,
            )
            return

        try:
            webbrowser.open(url)
        except Exception:
            self.app.notify(
                tr("Could not open Stripe Checkout in your browser."),
                severity="warning",
                markup=False,
            )

        auth = getattr(self.app, "auth_service", None)
        if auth is not None and hasattr(auth, "schedule_post_topup_refresh"):
            try:
                await auth.schedule_post_topup_refresh()
            except Exception:
                logger.debug("schedule_post_topup_refresh failed", exc_info=True)

    # ------------------------------------------------------------------
    # Public hand-offs called from AIConversationsScreen (Local + Cloud
    # tabs). Both pop the conversations screen on success — see callers.
    # ------------------------------------------------------------------

    def load_local_session(self, session_id: str) -> None:
        """Public alias so AIConversationsScreen's Local tab can swap
        the active chat thread to a saved local session.

        ``_load_session`` already does the right thing (clears the
        remote conversation pointer so a new turn starts a fresh
        Cloud row unless the saved session was paired). Wrapping it
        keeps the public surface stable if the implementation moves.
        """
        self._load_session(session_id)

    def load_remote_conversation(self, uuid: str) -> None:
        """Load a remote (hosted) conversation as the active chat thread.

        Fetches the full thread via
        ``app.ai_conversations_client.get(uuid)``, rebuilds a transient
        :class:`ChatSession` from the returned messages, swaps it in as
        the active session, and re-renders.

        The remote conversation_id is stored separately so the next
        :meth:`_do_send_servonaut` call passes it to ``stream_chat``
        for a continuation turn (server re-attaches the same
        conversation row).
        """
        client = getattr(self.app, "ai_conversations_client", None)
        if client is None:
            self.app.notify(
                tr("Conversations client not available."), severity="warning",
            )
            return

        async def _load() -> None:
            try:
                thread = await client.get(uuid)
            except Exception as exc:  # noqa: BLE001
                logger.exception("load_remote_conversation get failed")
                # A2 — exc may surface a server-controlled APIError.message
                # carrying Rich markup. ``markup=False`` keeps it literal.
                self.app.notify(
                    tr("Failed to load conversation: {error}", error=exc),
                    severity="error",
                    markup=False,
                )
                return

            from servonaut.services.chat_service import ChatMessage, ChatSession

            messages: List[ChatMessage] = []
            for raw in thread.get("messages") or []:
                role = str(raw.get("role") or "")
                # Tool / system messages are skipped — the local chat UI
                # only renders user / assistant bubbles.
                if role not in ("user", "assistant"):
                    continue
                content = raw.get("content")
                if isinstance(content, list):
                    # Anthropic-style content blocks → join text-only.
                    parts = [
                        b.get("text", "") for b in content
                        if isinstance(b, dict) and b.get("type") == "text"
                    ]
                    content = "\n".join(p for p in parts if p)
                if not isinstance(content, str):
                    content = str(content or "")
                messages.append(
                    ChatMessage(
                        role=role,
                        content=content,
                        timestamp=str(raw.get("timestamp") or "") or "",
                        provider="servonaut",
                    )
                )

            session = ChatSession(
                id=str(thread.get("id") or uuid),
                title=str(thread.get("title") or "Remote conversation"),  # not-ui: saved title
                messages=messages,
                remote_conversation_id=str(uuid),
            )
            self._session = session
            self._remote_conversation_id = str(uuid)
            self._total_tokens = 0
            self._total_cost = 0.0
            ChatPanel._clear_last_turn_debit(self)
            self.call_after_refresh(self._refresh_messages)

        self.run_worker(
            _load(),
            name="ai_chat_load_remote",
            group="ai_chat",
            exclusive=True,
        )


#: Where a declined destination can be included later (the Settings action).
_INCLUDE_LATER = tr(
    "To include notes and teammates' memory later, use \"Include notes and "
    "teammates' memory\" in Settings → AI chat and save."
)


def _close_if_shown(app: Any, modal: Any) -> None:
    """Close *modal* (now, or once it is shown again); never raises."""
    try:
        expire = getattr(modal, "expire", None)
        if callable(expire):
            expire()
        elif app.screen is modal:
            modal.dismiss(None)
    except Exception:  # noqa: BLE001 — best-effort cleanup
        logger.debug("Could not close the consent dialog", exc_info=True)
