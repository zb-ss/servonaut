"""Voice Input settings panel — opt-in switch plus a guided setup card.

Voice input is the one feature that cannot be turned on by flipping a
config value: it needs a few hundred megabytes of Python packages, a
system library pip cannot provide, a microphone, and model weights. So
this panel is built around a readiness card that names each requirement
and offers the action for the first unmet one, instead of a single
button that would silently half-succeed.

Nothing here downloads on its own. Every fetch is behind a button whose
label states the size first — the same opt-in stance the rest of the app
takes toward anything that leaves or enters the machine.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
from typing import Any, Callable, Coroutine, Dict, Optional

from servonaut.i18n import tr, trn
from servonaut.utils.markup import escape_markup as escape
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Input, ProgressBar, Select, Static, Switch

from servonaut.config.schema import (
    CONVERSATION_IDLE_SECONDS_MAX,
    CONVERSATION_IDLE_SECONDS_MIN,
    TTS_SPEED_MAX,
    TTS_SPEED_MIN,
    VAD_SILENCE_MS_MAX,
    VAD_SILENCE_MS_MIN,
)
from servonaut.runtime import DistributionKind
from servonaut.screens.settings.base import SettingsPanel, ValidationError
from servonaut.screens.settings.forms import setting_row
from servonaut.services.voice_engines import (
    DEFAULT_TTS_VOICE,
    ENGINES,
    KOKORO_VOICES,
    NEMOTRON_LATENCY_OPTIONS,
    engine_spec,
    human_bytes,
)
from servonaut.services.voice_models import KOKORO_TTS_SPEC
from servonaut.utils.credential_scrub import scrub_credentials

logger = logging.getLogger(__name__)

# Offered model sizes, ordered fastest → most accurate. Kept to the sizes
# worth choosing from a TUI: the multi-gigabyte ones are reachable by
# editing config.json but do not belong in a dropdown on a laptop.
_MODEL_OPTIONS = [
    (tr("tiny — fastest, least accurate"), "tiny"),
    (tr("base — fast"), "base"),
    (tr("small — recommended"), "small"),
    (tr("distil-small.en — English only, ~2x faster than small"), "distil-small.en"),
    (tr("medium — slow, most accurate here"), "medium"),
]

# Glyphs for the readiness rows. Plain characters only: emoji carrying a
# VS16 variant selector corrupt row rendering in some terminals.
_OK = tr("[$text-success]OK[/$text-success]")
_MISSING = "[$text-error]--[/$text-error]"

_MAX_RECORDING_CEILING = 600

# Engine choices, ordered so the lighter download comes first.
_ENGINE_OPTIONS = [
    (ENGINES["whisper"].label, "whisper"),
    (ENGINES["nemotron"].label, "nemotron"),
]

# Streaming chunk sizes. Smaller shows words sooner; all are the same
# download, so the only trade is latency against a little accuracy.
_LATENCY_OPTIONS = [
    (tr("{ms} ms — recommended", ms=ms) if ms == 320 else tr("{ms} ms", ms=ms), ms)
    for ms in NEMOTRON_LATENCY_OPTIONS
]

# Bounds for the spoken-reply playback rate — the config schema's clamp
# window, imported rather than mirrored so the form rejects exactly what
# the config layer would otherwise silently rewrite on load.
_TTS_SPEED_MIN = TTS_SPEED_MIN
_TTS_SPEED_MAX = TTS_SPEED_MAX

# pip extra that carries the speech-synthesis runtime — the last-resort
# copy beside an unmet packages row, used only when no setup service is
# around to build the install-method-aware command.
_TTS_INSTALL_HINT = "pip install 'servonaut[voice-output]'"  # not-ui: command


# Keyed by (accent, gender, is the default voice).
_VOICE_LABELS: Dict[tuple, Callable[[str], str]] = {
    ("american", "female", False): lambda name: tr("{name} (American female)", name=name),
    ("american", "male", False): lambda name: tr("{name} (American male)", name=name),
    ("british", "female", False): lambda name: tr("{name} (British female)", name=name),
    ("british", "male", False): lambda name: tr("{name} (British male)", name=name),
    ("american", "female", True): lambda name: tr(
        "{name} (American female) — default", name=name
    ),
    ("american", "male", True): lambda name: tr(
        "{name} (American male) — default", name=name
    ),
    ("british", "female", True): lambda name: tr(
        "{name} (British female) — default", name=name
    ),
    ("british", "male", True): lambda name: tr(
        "{name} (British male) — default", name=name
    ),
}


def tts_voice_label(name: str) -> str:
    """Human-readable dropdown label for a Kokoro voice name.

    The names encode accent and gender in their prefix (``af_`` American
    female, ``bm_`` British male, …); spelling that out beats asking the
    user to decode a naming scheme they have never seen.
    """
    accent = "american" if name.startswith("a") else "british"
    gender = "female" if len(name) > 1 and name[1] == "f" else "male"
    return _VOICE_LABELS[accent, gender, name == DEFAULT_TTS_VOICE](name)


_TTS_VOICE_OPTIONS = [(tts_voice_label(name), name) for name in KOKORO_VOICES]


def parse_tts_speed(raw: str) -> float:
    """Validate a playback-rate field and return the parsed value.

    Kept pure so the validation bounds are testable without widgets.

    Raises:
        ValueError: When *raw* is not a number, or is outside the
            supported window (NaN fails the range comparison too).
    """
    value = float(raw)
    if not _TTS_SPEED_MIN <= value <= _TTS_SPEED_MAX:
        raise ValueError(
            f"speed {value} is outside {_TTS_SPEED_MIN}-{_TTS_SPEED_MAX}"  # not-ui: exception text, not shown
        )
    return value


def parse_vad_silence_ms(raw: str) -> int:
    """Validate the end-of-turn silence field and return the parsed value.

    Pure like :func:`parse_tts_speed`, and bounded by the schema's shared
    clamp window so the form rejects exactly what the config layer would
    otherwise silently rewrite on load.

    Raises:
        ValueError: When *raw* is not a whole number or is outside the
            supported window.
    """
    value = int(raw)
    if not VAD_SILENCE_MS_MIN <= value <= VAD_SILENCE_MS_MAX:
        raise ValueError(
            f"silence {value} is outside "  # not-ui: exception text, not shown
            f"{VAD_SILENCE_MS_MIN}-{VAD_SILENCE_MS_MAX}"
        )
    return value


def parse_conversation_idle_seconds(raw: str) -> int:
    """Validate the stop-listening-after field and return the parsed value.

    Same stance as :func:`parse_vad_silence_ms`: the bound is the
    schema's, imported not mirrored.

    Raises:
        ValueError: When *raw* is not a whole number or is outside the
            supported window.
    """
    value = int(raw)
    if not CONVERSATION_IDLE_SECONDS_MIN <= value <= CONVERSATION_IDLE_SECONDS_MAX:
        raise ValueError(
            f"idle window {value} is outside "  # not-ui: exception text, not shown
            f"{CONVERSATION_IDLE_SECONDS_MIN}-{CONVERSATION_IDLE_SECONDS_MAX}"
        )
    return value


def vad_model_action(model_ok: bool, download_hint: str = "") -> tuple:
    """(label, widget id, variant) for the voice-detection model button.

    Pure for the same reason as :func:`tts_model_action` — including the
    promise that the download button states its size (small as it is)
    before anything is fetched.
    """
    if model_ok:
        return (
            tr("Remove voice-detection model"), "voice_btn_vad_remove", "error",
        )
    return (
        tr("Download voice-detection model ({size})", size=download_hint)
        if download_hint else tr("Download voice-detection model (small)"),
        "voice_btn_vad_download",
        "primary",
    )


def tts_package_note(packages_ok: bool, install_command: str = "") -> str:
    """Note shown beside the speech-packages readiness row.

    Args:
        packages_ok: Whether the synthesis runtime is importable.
        install_command: Install-method-aware command to show while it is
            not, so a pipx user sees a pipx command instead of a pip line
            that would target the wrong interpreter.
    """
    if packages_ok:
        return tr("installed")
    return install_command or _TTS_INSTALL_HINT


def tts_package_action(packages_ok: bool) -> Optional[tuple]:
    """(label, widget id, variant) for the speech-packages action button.

    ``None`` once the packages are importable — an install button next to
    a satisfied requirement is an invitation to disturb a working setup.
    Pure for the same reason as :func:`tts_model_action`.
    """
    if packages_ok:
        return None
    return (tr("Install speech packages"), "voice_btn_tts_install", "primary")


def tts_model_note(model_ok: bool, *, on_disk: int, download_hint: str) -> str:
    """Note shown beside the speech-model readiness row.

    Args:
        model_ok: Whether the model is complete on disk.
        on_disk: Its current on-disk footprint in bytes.
        download_hint: The setup service's download-size wording, shown
            while the model is absent so the fetch is opted into with the
            cost in view.
    """
    if model_ok:
        return tr("cached, {size} on disk", size=human_bytes(on_disk))
    return download_hint


def tts_model_action(model_ok: bool) -> tuple:
    """(label, widget id, variant) for the speech-model action button.

    Pure so the download-vs-remove decision — and the promise that the
    download button states its size before anything is fetched — is
    testable without mounting the panel.
    """
    if model_ok:
        return (tr("Remove speech model"), "voice_btn_tts_remove", "error")
    return (
        tr(
            "Download speech model (~{size})",
            size=human_bytes(KOKORO_TTS_SPEC.total_download_bytes),
        ),
        "voice_btn_tts_download",
        "primary",
    )


def requirement_note(
    requirement: str, readiness: Any, *, download_hint: str = "~200 MB"
) -> str:
    """Short note shown beside a requirement's OK/missing state.

    Kept as a pure function of the readiness verdict because the wording
    has to stay honest about what was actually established: the device
    check only runs once the audio stack imports, so an unmet microphone
    requirement means "not checked yet" until PortAudio resolves — saying
    "none found" there would invent a cause.

    Args:
        requirement: One of ``packages``, ``portaudio``, ``device``.
        readiness: The current :class:`VoiceReadiness`.
        download_hint: Install footprint shown for missing packages. Differs
            per engine, so the caller supplies it.

    Returns:
        The note, or an empty string for an unknown requirement.
    """
    if requirement == "packages":
        if readiness.packages_ok:
            return tr("installed")
        return tr("{size} download", size=download_hint)
    if requirement == "portaudio":
        return tr("found") if readiness.portaudio_ok else tr("system package, needs sudo")
    if requirement == "device":
        if readiness.device_ok:
            return tr("detected")
        if not readiness.portaudio_ok:
            return tr("not checked yet")
        return tr("none found — expected when running over SSH")
    return ""


class VoicePanel(SettingsPanel):
    """Settings panel for local speech-to-text.

    Fields covered
    --------------
    - voice.enabled               — bool switch, the opt-in
    - voice.model_size            — select
    - voice.language              — str, ISO 639-1 or "auto"
    - voice.input_device          — Optional[str], capture device name
    - voice.max_recording_seconds — int, hard cap per dictation
    - voice.auto_submit           — bool switch, send without review
    - voice.tts_enabled           — bool switch, read replies aloud
    - voice.tts_voice             — select, Kokoro voice name
    - voice.tts_speed             — float, playback rate (0.5-2.0)
    - voice.output_device         — Optional[str], playback device name
    - voice.conversation_mode     — bool switch, hands-free loop on open
    - voice.vad_silence_ms        — int, trailing silence that ends a turn
    - voice.conversation_idle_seconds — int, quiet window before the loop stops
    - voice.barge_in              — bool switch, speak over a reply to cut it

    Setup actions (immediate, not saved with the form): install the
    packages, download or remove the dictation and speech models,
    re-check readiness.
    """

    PANEL_ID = "voice"
    TITLE = tr("Voice input")
    DESCRIPTION = tr("Local dictation, spoken replies and hands-free conversation.")

    DEFAULT_CSS = """
    VoicePanel .voice-section-header {
        margin: 1 0 0 0;
        text-style: bold;
        color: $accent;
    }
    VoicePanel .voice-help {
        color: $text-muted;
        height: auto;
        padding: 0 0 0 1;
    }
    VoicePanel #voice_status_banner {
        height: auto;
        padding: 0 1;
        margin-bottom: 1;
    }
    VoicePanel .voice-req-row {
        height: auto;
        margin: 0 0 0 1;
    }
    VoicePanel .voice-req-label {
        width: 22;
    }
    VoicePanel .voice-req-state {
        width: 1fr;
    }
    VoicePanel .voice-command {
        color: $text-muted;
        height: auto;
        padding: 0 0 0 3;
    }
    VoicePanel .voice-action-row {
        height: auto;
        margin: 0 0 1 3;
    }
    VoicePanel .voice-action-row Button {
        margin-right: 1;
    }
    VoicePanel #voice_download_row {
        height: auto;
        margin: 0 0 1 3;
    }
    VoicePanel #voice_download_row.hidden {
        display: none;
    }
    VoicePanel #voice_download_label {
        height: auto;
        color: $text-muted;
    }
    """

    def __init__(self) -> None:
        super().__init__()
        # Last resolved readiness, kept so button handlers do not re-probe
        # (which would re-enumerate audio devices on every click).
        self._readiness: Optional[Any] = None
        # Keep a failed probe visible while edits reuse the last known state.
        self._readiness_error: Optional[str] = None
        # True while an install or download worker is in flight, so the
        # action buttons cannot be double-fired.
        self._busy = False
        # The model the panel was loaded with, so a save can tell whether
        # the user switched away from weights that are still on disk.
        self._loaded_engine = "whisper"
        self._loaded_model_size = "small"
        self._loaded_latency = 320
        self._loaded_tts_enabled = False
        self._loaded_conversation_mode = False

    # ------------------------------------------------------------------
    # Composition
    # ------------------------------------------------------------------

    def form_rows(self) -> ComposeResult:
        """Yield the opt-in switch, the readiness card, and the tunables."""
        with Vertical(classes="settings-form-section settings-analysis-section settings-analysis-context"):
            yield Static("", id="voice_status_banner")
            yield setting_row(
                tr("Enable voice input"),
                Switch(value=False, id="voice_enabled"),
            )
            yield Static(
                tr(
                    "Speech is transcribed on this machine — audio is never uploaded. "
                    "Turning this on adds a microphone button to the chat panel; it "
                    "downloads nothing by itself."
                ),
                classes="voice-help",
            )
        with Vertical(classes="settings-form-section settings-analysis-section"):
            yield Static(tr("Setup"), classes="voice-section-header")
            yield Static(
                tr("These actions run immediately and are not part of Save."),
                classes="voice-help",
            )
            yield Vertical(id="voice_requirements")
            with Vertical(id="voice_download_row", classes="hidden"):
                yield Static("", id="voice_download_label")
                yield ProgressBar(
                    total=None, show_eta=True, id="voice_download_bar"
                )
            yield Horizontal(
                Button(tr("Re-check"), id="voice_btn_recheck", variant="default"),
                classes="voice-action-row",
            )
        with Vertical(classes="settings-form-section settings-analysis-section"):
            yield Static(tr("Transcription"), classes="voice-section-header")
            yield setting_row(
                tr("Engine"),
                Select(_ENGINE_OPTIONS, id="voice_engine", allow_blank=False),
            )
            yield Static("", id="voice_engine_summary", classes="voice-help")
            yield setting_row(
                tr("Model size (Whisper only)"),
                Select(_MODEL_OPTIONS, id="voice_model_size", allow_blank=False),
            )
            yield setting_row(
                tr("Latency (streaming only)"),
                Select(_LATENCY_OPTIONS, id="voice_latency", allow_blank=False),
            )
            yield setting_row(
                tr("Language (ISO code, or 'auto')"),
                Input(placeholder="en", id="voice_language"),  # not-ui: language code
            )
            yield Static(
                tr(
                    "Pin the language when you know it — 'auto' costs an extra "
                    "detection pass and misfires on short phrases."
                ),
                classes="voice-help",
            )
            yield setting_row(
                tr("Input device (blank = system default)"),
                Input(placeholder=tr("default"), id="voice_input_device"),
            )
            yield setting_row(
                tr("Max seconds per recording"),
                Input(placeholder="60", id="voice_max_recording_seconds"),
            )
            yield setting_row(
                tr("Send dictation automatically"),
                Switch(value=False, id="voice_auto_submit"),
            )
            yield Static(
                tr(
                    "Off by default: the assistant can run commands, and with this on "
                    "a misheard word reaches it unedited. Leave it off to review each "
                    "transcript in the input box before sending."
                ),
                classes="voice-help",
            )
        with Vertical(classes="settings-form-section settings-analysis-section"):
            yield Static(tr("Spoken replies"), classes="voice-section-header")
            yield setting_row(
                tr("Read replies aloud"),
                Switch(value=False, id="voice_tts_enabled"),
            )
            yield Static(
                tr(
                    "Replies are synthesised on this machine — text is never sent to "
                    "a speech service. Needs the speech model below; while playing, "
                    "ctrl+o in the chat panel stops it."
                ),
                classes="voice-help",
            )
            yield Vertical(id="voice_tts_requirements")
            yield setting_row(
                tr("Voice"),
                Select(_TTS_VOICE_OPTIONS, id="voice_tts_voice", allow_blank=False),
            )
            yield setting_row(
                tr(
                    "Speed ({min}-{max}, 1.0 = normal)",
                    min=_TTS_SPEED_MIN,
                    max=_TTS_SPEED_MAX,
                ),
                Input(placeholder="1.0", id="voice_tts_speed"),
            )
            yield setting_row(
                tr("Output device (blank = system default)"),
                Input(placeholder=tr("default"), id="voice_output_device"),
            )
        with Vertical(classes="settings-form-section settings-analysis-section"):
            yield Static(tr("Conversation"), classes="voice-section-header")
            yield setting_row(
                tr("Hands-free conversation on open"),
                Switch(value=False, id="voice_conversation_mode"),
            )
            yield Static(
                tr(
                    "When on, opening a new chat panel starts the hands-free loop if "
                    "voice setup is ready: the microphone stays open between "
                    "turns, what you said is sent automatically when you stop "
                    "talking, and — "
                    "when spoken replies are enabled above — the reply is read "
                    "aloud before listening resumes. F2 or Ctrl+G collapses chat and "
                    "stops listening and speech while keeping your draft and text "
                    "reply. Restoring chat does not restart listening or playback. "
                    "Ctrl+N in chat starts or stops hands-free mode; during a spoken "
                    "reply it interrupts the reply and resumes listening. Needs the small "
                    "voice-detection model below on top of the transcription model "
                    "above (plus the speech model when replies are spoken)."
                ),
                classes="voice-help",
            )
            yield Vertical(id="voice_vad_requirements")
            yield setting_row(
                tr(
                    "End a turn after silence (ms, {min}-{max})",
                    min=VAD_SILENCE_MS_MIN,
                    max=VAD_SILENCE_MS_MAX,
                ),
                Input(placeholder="800", id="voice_vad_silence_ms"),
            )
            yield setting_row(
                tr(
                    "Stop listening after quiet (seconds, {min}-{max})",
                    min=CONVERSATION_IDLE_SECONDS_MIN,
                    max=CONVERSATION_IDLE_SECONDS_MAX,
                ),
                Input(placeholder="60", id="voice_conversation_idle_seconds"),
            )
            yield Static(
                tr(
                    "The loop closes the microphone and drops back to idle after "
                    "this long with no speech, so walking away never leaves a hot "
                    "mic behind."
                ),
                classes="voice-help",
            )
            yield setting_row(
                tr("Interrupt by speaking (needs headphones)"),
                Switch(value=False, id="voice_barge_in"),
            )
            yield Static(
                tr(
                    "When on, speaking over a reply cuts it short and the loop "
                    "listens to you instead. While the reply plays the microphone "
                    "is open for voice detection only — nothing is transcribed. "
                    "Wear headphones: on speakers the microphone hears the "
                    "assistant's own voice, so it interrupts its own replies. "
                    "Leave it off to keep the microphone fully closed while the "
                    "assistant thinks and speaks."
                ),
                classes="voice-help",
            )

    # ------------------------------------------------------------------
    # Load / dirty / save
    # ------------------------------------------------------------------

    def load(self) -> None:
        """Populate widgets from config and render the readiness card."""
        config = self.app.config_manager.get()
        voice = config.voice

        self.query_one("#voice_enabled", Switch).value = bool(voice.enabled)
        self.query_one("#voice_engine", Select).value = engine_spec(voice.engine).id

        latency = int(getattr(voice, "nemotron_latency_ms", 320) or 320)
        latency_select = self.query_one("#voice_latency", Select)
        offered_latencies = {value for _label, value in _LATENCY_OPTIONS}
        if latency not in offered_latencies:
            latency_select.set_options([(tr("{ms} ms (from config)", ms=latency), latency),
                                        *_LATENCY_OPTIONS])
        latency_select.value = latency

        size = voice.model_size
        offered = {value for _label, value in _MODEL_OPTIONS}
        # A size set by hand in config.json (or by a newer release) must not
        # be clobbered just because the dropdown does not list it.
        select = self.query_one("#voice_model_size", Select)
        if size in offered:
            select.value = size
        else:
            select.set_options([(tr("{name} (from config)", name=size), size), *_MODEL_OPTIONS])
            select.value = size

        self.query_one("#voice_language", Input).value = voice.language or ""
        self.query_one("#voice_input_device", Input).value = voice.input_device or ""
        self.query_one("#voice_max_recording_seconds", Input).value = str(
            voice.max_recording_seconds
        )
        self.query_one("#voice_auto_submit", Switch).value = bool(voice.auto_submit)

        self.query_one("#voice_tts_enabled", Switch).value = bool(
            getattr(voice, "tts_enabled", False)
        )
        tts_voice = getattr(voice, "tts_voice", DEFAULT_TTS_VOICE) or DEFAULT_TTS_VOICE
        voice_select = self.query_one("#voice_tts_voice", Select)
        # A voice set by hand in config.json (or by a newer release) must
        # not be clobbered just because the dropdown does not list it —
        # same stance the model-size dropdown takes above.
        if tts_voice not in KOKORO_VOICES:
            voice_select.set_options(
                [(tr("{name} (from config)", name=tts_voice), tts_voice), *_TTS_VOICE_OPTIONS]
            )
        voice_select.value = tts_voice
        self.query_one("#voice_tts_speed", Input).value = (
            f"{getattr(voice, 'tts_speed', 1.0):g}"
        )
        self.query_one("#voice_output_device", Input).value = (
            getattr(voice, "output_device", None) or ""
        )

        self.query_one("#voice_conversation_mode", Switch).value = bool(
            getattr(voice, "conversation_mode", False)
        )
        self.query_one("#voice_vad_silence_ms", Input).value = str(
            getattr(voice, "vad_silence_ms", 800)
        )
        self.query_one("#voice_conversation_idle_seconds", Input).value = str(
            getattr(voice, "conversation_idle_seconds", 60)
        )
        self.query_one("#voice_barge_in", Switch).value = bool(
            getattr(voice, "barge_in", False)
        )

        # Remembered so persist() can tell whether the user switched away
        # from a model that is still occupying disk.
        self._loaded_engine = engine_spec(voice.engine).id
        self._loaded_model_size = voice.model_size
        self._loaded_latency = latency
        self._loaded_tts_enabled = bool(getattr(voice, "tts_enabled", False))
        self._loaded_conversation_mode = bool(
            getattr(voice, "conversation_mode", False)
        )

        self._sync_engine_rows()
        self._sync_setup_service_config()
        self._refresh_readiness()
        self._snapshot_now()

    def current_values(self) -> Dict[str, Any]:
        """Return current widget values for dirty comparison."""
        return {
            "enabled": self.query_one("#voice_enabled", Switch).value,
            "model_size": str(self.query_one("#voice_model_size", Select).value),
            "language": self.query_one("#voice_language", Input).value.strip(),
            "input_device": self.query_one("#voice_input_device", Input).value.strip(),
            "max_recording_seconds": self.query_one(
                "#voice_max_recording_seconds", Input
            ).value.strip(),
            "auto_submit": self.query_one("#voice_auto_submit", Switch).value,
            "engine": str(self.query_one("#voice_engine", Select).value),
            "nemotron_latency_ms": int(self.query_one("#voice_latency", Select).value),
            "tts_enabled": self.query_one("#voice_tts_enabled", Switch).value,
            "tts_voice": str(self.query_one("#voice_tts_voice", Select).value),
            "tts_speed": self.query_one("#voice_tts_speed", Input).value.strip(),
            "output_device": self.query_one(
                "#voice_output_device", Input
            ).value.strip(),
            "conversation_mode": self.query_one(
                "#voice_conversation_mode", Switch
            ).value,
            "vad_silence_ms": self.query_one(
                "#voice_vad_silence_ms", Input
            ).value.strip(),
            "conversation_idle_seconds": self.query_one(
                "#voice_conversation_idle_seconds", Input
            ).value.strip(),
            "barge_in": self.query_one("#voice_barge_in", Switch).value,
        }

    def collect(self) -> Dict[str, Any]:
        """Validate widgets and return the fields to persist.

        Raises:
            ValidationError: On any invalid field value.
        """
        values = self.current_values()

        language = values["language"] or "en"
        # A stray sentence here would be passed straight to the model as a
        # language code and rejected mid-dictation, so bound it to the
        # shapes the backend accepts.
        if language != "auto" and not (2 <= len(language) <= 5):
            raise ValidationError(
                "voice_language",
                tr("Language must be an ISO code such as 'en', or 'auto'."),
            )

        seconds_raw = values["max_recording_seconds"] or "60"
        try:
            seconds = int(seconds_raw)
        except ValueError:
            raise ValidationError(
                "voice_max_recording_seconds", tr("Max seconds must be a whole number.")
            ) from None
        if not 1 <= seconds <= _MAX_RECORDING_CEILING:
            raise ValidationError(
                "voice_max_recording_seconds",
                tr("Max seconds must be between 1 and {max}.", max=_MAX_RECORDING_CEILING),
            )

        speed_raw = values["tts_speed"] or "1.0"
        try:
            tts_speed = parse_tts_speed(speed_raw)
        except ValueError:
            # The schema would clamp a bad value on the next load, but a
            # silent rewrite of what the user just typed is worse than
            # telling them the accepted window.
            raise ValidationError(
                "voice_tts_speed",
                tr(
                    "Speed must be a number between {min} and {max}.",
                    min=_TTS_SPEED_MIN,
                    max=_TTS_SPEED_MAX,
                ),
            ) from None

        silence_raw = values["vad_silence_ms"] or "800"
        try:
            vad_silence_ms = parse_vad_silence_ms(silence_raw)
        except ValueError:
            # Same stance as the speed field: the schema would clamp a bad
            # value on the next load, but silently rewriting what the user
            # just typed is worse than naming the accepted window.
            raise ValidationError(
                "voice_vad_silence_ms",
                tr(
                    "Silence must be a whole number of milliseconds between "
                    "{min} and {max}.",
                    min=VAD_SILENCE_MS_MIN,
                    max=VAD_SILENCE_MS_MAX,
                ),
            ) from None

        idle_raw = values["conversation_idle_seconds"] or "60"
        try:
            conversation_idle_seconds = parse_conversation_idle_seconds(idle_raw)
        except ValueError:
            raise ValidationError(
                "voice_conversation_idle_seconds",
                tr(
                    "The quiet window must be a whole number of seconds between "
                    "{min} and {max}.",
                    min=CONVERSATION_IDLE_SECONDS_MIN,
                    max=CONVERSATION_IDLE_SECONDS_MAX,
                ),
            ) from None

        return {
            "enabled": bool(values["enabled"]),
            "model_size": values["model_size"],
            "language": language,
            "input_device": values["input_device"] or None,
            "max_recording_seconds": seconds,
            "auto_submit": bool(values["auto_submit"]),
            "engine": engine_spec(values["engine"]).id,
            "nemotron_latency_ms": int(values["nemotron_latency_ms"]),
            "tts_enabled": bool(values["tts_enabled"]),
            "tts_voice": values["tts_voice"] or DEFAULT_TTS_VOICE,
            "tts_speed": tts_speed,
            "output_device": values["output_device"] or None,
            "conversation_mode": bool(values["conversation_mode"]),
            "vad_silence_ms": vad_silence_ms,
            "conversation_idle_seconds": conversation_idle_seconds,
            "barge_in": bool(values["barge_in"]),
        }

    def persist(self) -> None:
        """Validate, then replace the nested voice config.

        Read-modify-write via :func:`dataclasses.replace` so a field added
        to :class:`~servonaut.config.schema.VoiceConfig` by a later release
        survives a save from this panel.
        """
        fields = self.collect()

        config = self.app.config_manager.get()
        updated = dataclasses.replace(
            config.voice,
            enabled=fields["enabled"],
            model_size=fields["model_size"],
            language=fields["language"],
            input_device=fields["input_device"],
            max_recording_seconds=fields["max_recording_seconds"],
            auto_submit=fields["auto_submit"],
            engine=fields["engine"],
            nemotron_latency_ms=fields["nemotron_latency_ms"],
            tts_enabled=fields["tts_enabled"],
            tts_voice=fields["tts_voice"],
            tts_speed=fields["tts_speed"],
            output_device=fields["output_device"],
            conversation_mode=fields["conversation_mode"],
            vad_silence_ms=fields["vad_silence_ms"],
            conversation_idle_seconds=fields["conversation_idle_seconds"],
            barge_in=fields["barge_in"],
        )
        self.app.config_manager.update(voice=updated)

        # The running services hold the old config object and a cached
        # availability verdict; both would otherwise describe the settings
        # the user just replaced.
        self._rebind_services(updated)
        self._finish_save()
        self._refresh_readiness(force=True)

        switched = (
            fields["engine"] != self._loaded_engine
            or fields["model_size"] != self._loaded_model_size
            or fields["nemotron_latency_ms"] != self._loaded_latency
            # Turning spoken replies off strands the speech model the
            # same way an engine switch strands the old weights.
            or fields["tts_enabled"] != self._loaded_tts_enabled
            # Turning conversation mode off strands the voice-detection
            # model the same way.
            or fields["conversation_mode"] != self._loaded_conversation_mode
        )
        self._loaded_engine = fields["engine"]
        self._loaded_model_size = fields["model_size"]
        self._loaded_latency = fields["nemotron_latency_ms"]
        self._loaded_tts_enabled = fields["tts_enabled"]
        self._loaded_conversation_mode = fields["conversation_mode"]
        if switched:
            # Offer to reclaim the previous download rather than leaving
            # several hundred megabytes stranded in a cache nobody checks.
            self._offer_model_cleanup()

    def _offer_model_cleanup(self) -> None:
        """Ask whether to delete models the new configuration no longer uses."""
        service = self._setup_service()
        if service is None:
            return
        try:
            stale = service.stale_models(
                active_engine=self._selected_engine(),
                active_model_size=self._selected_model_size(),
                active_latency_ms=self._selected_latency(),
                active_tts_enabled=self._selected_tts_enabled(),
                active_conversation_mode=self._selected_conversation_mode(),
            )
        except Exception:  # noqa: BLE001 — an inventory failure must not break the save
            logger.debug("Could not inventory voice models", exc_info=True)
            return
        if not stale:
            return

        from servonaut.screens.voice_model_cleanup_modal import VoiceModelCleanupModal

        def _resolve(remove: Optional[bool]) -> None:
            if not remove:
                return
            freed = 0
            failures = []
            for model in stale:
                ok, message = service.remove_installed(model)
                if ok:
                    freed += model.size_bytes
                else:
                    failures.append(message)
            if failures:
                self.app.notify("; ".join(failures), severity="error", markup=False)
            else:
                self.app.notify(
                    trn(
                        "Removed {count} unused model(s), freeing {size}.",
                        "Removed {count} unused model(s), freeing {size}.",
                        count=len(stale),
                        size=human_bytes(freed),
                    ),
                    severity="information",
                    markup=False,
                )
            self._refresh_readiness(force=True)

        self.app.push_screen(
            VoiceModelCleanupModal(stale, self._pending_model_label()),
            _resolve,
        )

    def _sync_engine_rows(self) -> None:
        """Show only the rows that apply to the selected engine.

        A latency control means nothing for the batch engine and a model
        size means nothing for the streaming one, so the irrelevant row is
        hidden rather than left to be set and silently ignored.
        """
        try:
            engine_id = str(self.query_one("#voice_engine", Select).value)
            summary = self.query_one("#voice_engine_summary", Static)
            size_row = self.query_one("#voice_model_size", Select).parent
            latency_row = self.query_one("#voice_latency", Select).parent
        except Exception:  # noqa: BLE001 — called before compose completes
            return

        spec = engine_spec(engine_id)
        summary.update(escape(spec.summary))
        if size_row is not None:
            size_row.display = not spec.streaming
        if latency_row is not None:
            latency_row.display = spec.streaming

    def _rebind_services(self, updated: Any) -> None:
        """Point the live voice services at the saved config.

        An engine change replaces the input service outright: the two
        engines are different classes, so reconfiguring the old instance
        would leave the batch engine running under a streaming label.
        """
        if self._is_packaged_desktop():
            self._rebind_worker_services(updated)
            return
        if engine_spec(updated.engine).id != self._loaded_engine:
            try:
                from servonaut.services.voice_engines import build_voice_input_service
                self.app.voice_input_service = build_voice_input_service(updated)
            except Exception:  # noqa: BLE001 — a rebuild failure must not fail the save
                logger.error("Could not rebuild the voice input service", exc_info=True)

        # The output service is rebuilt on every save rather than only on
        # a switch: construction is cheap (the synthesis engine loads on
        # first utterance), and a rebuild is the one move that reliably
        # applies a new voice, speed and output device together. The old
        # instance is closed, not just stopped: close() ends its worker
        # thread and releases any loaded synthesis engine, so repeated
        # saves cannot accumulate orphaned threads and model weights.
        try:
            from servonaut.services.voice_engines import build_voice_output_service
            old = getattr(self.app, "voice_output_service", None)
            if old is not None:
                shutdown = getattr(old, "close", None) or getattr(old, "stop", None)
                if callable(shutdown):
                    shutdown()
            self.app.voice_output_service = build_voice_output_service(updated)
        except Exception:  # noqa: BLE001 — a rebuild failure must not fail the save
            logger.error("Could not rebuild the voice output service", exc_info=True)

        # The conversation loop is rebuilt on every save too: it reads its
        # turn-taking knobs from the config object it was constructed with,
        # and construction is cheap (nothing probed or loaded). The old
        # loop is stopped first — an active session driving a retired
        # capture service would hold the microphone open with no owner.
        try:
            from servonaut.services.voice_engines import (
                build_voice_conversation_service,
            )
            old_loop = getattr(self.app, "voice_conversation_service", None)
            if old_loop is not None:
                stop = getattr(old_loop, "stop", None)
                if callable(stop):
                    # join=False: this runs on the UI thread (the Save
                    # button handler), and joining a listener thread that
                    # is mid-transcription would freeze the whole
                    # interface for seconds. The loop's session-
                    # generation checks make the retired thread's late
                    # completion harmless.
                    try:
                        stop(join=False)
                    except TypeError:
                        # A stand-in without the keyword (tests, older
                        # doubles): fall back to the bare call.
                        stop()
            app = self.app
            self.app.voice_conversation_service = build_voice_conversation_service(
                updated,
                # Callables, not instances: the loop must always resolve
                # the services the NEXT save may replace again.
                input_service=lambda: getattr(app, "voice_input_service", None),
                output_service=lambda: getattr(app, "voice_output_service", None),
            )
        except Exception:  # noqa: BLE001 — a rebuild failure must not fail the save
            logger.error(
                "Could not rebuild the voice conversation service", exc_info=True
            )

        self._rebind_configs(updated, ("voice_input_service", "voice_output_service"))
        self._use_config(updated)

    def _use_config(self, config: Any) -> None:
        """Point the setup service at *config* (a pending selection or a save)."""
        service = self._setup_service()
        if service is None:
            return
        try:
            service.use_config(config)
        except Exception:  # noqa: BLE001 — UI boundary; a stale verdict must not fail the save
            logger.debug("Could not point the voice setup service at new settings", exc_info=True)

    def _rebind_configs(self, updated: Any, attrs: tuple) -> None:
        """Hand *updated* to each named service and drop its cached verdict."""
        for attr in attrs:
            service = getattr(self.app, attr, None)
            if service is None:
                continue
            try:
                service._config = updated  # noqa: SLF001 — services are constructed with the config, not reloaded
                reset = getattr(service, "reset_availability", None)
                if callable(reset):
                    reset()
            except Exception:  # noqa: BLE001 — a stale service must not fail the save
                logger.debug("Could not rebind %s to the new voice config", attr, exc_info=True)

    def _is_packaged_desktop(self) -> bool:
        """Whether voice runs in the packaged desktop's separate worker process."""
        layout = getattr(self.app, "runtime_layout", None)
        return getattr(layout, "kind", None) is DistributionKind.PACKAGED_DESKTOP

    def _rebind_worker_services(self, updated: Any) -> None:
        """Apply saved settings to the packaged desktop's worker-backed services.

        Those services forward to one voice worker process. Rebuilding them
        in-process, as a save does elsewhere, would swap the worker for
        engines this build does not carry, so they are kept: their settings
        are rebound here and the worker gets the new settings off the event
        loop (reconfiguring it can wait on a model load).
        """
        self._rebind_configs(
            updated,
            ("voice_input_service", "voice_output_service", "voice_conversation_service"),
        )
        # Synchronously first, so the re-probe right after the save already
        # answers for the new settings.
        self._use_config(updated)
        service = self._setup_service()
        if service is None:
            return
        self._run_app_worker(self._do_apply_config(service, updated), "voice_apply_config")

    async def _do_apply_config(self, service: Any, updated: Any) -> None:
        """Worker: hand the saved settings to the voice worker, reporting failure."""
        try:
            success, message = await service.apply_config(updated)
        except Exception as exc:  # noqa: BLE001 — UI boundary; must never end the app
            reason = scrub_credentials(str(exc))
            logger.error("Applying voice settings to the worker raised: %s", reason)
            success, message = False, tr(
                "Voice settings were saved but not applied: {reason}", reason=reason
            )
        if not success:
            self.app.notify(message, severity="warning", markup=False)

    def _run_app_worker(self, work: Coroutine[Any, Any, None], name: str) -> None:
        """Run *work* on the app rather than this panel.

        Leaving Settings removes the panel and cancels its workers; an
        install, a runtime repair or a settings hand-off must finish (and
        report) regardless.
        """
        self.app.run_worker(work, name=name, group="voice_setup", exclusive=False)

    # ------------------------------------------------------------------
    # Readiness card
    # ------------------------------------------------------------------

    def _setup_service(self) -> Optional[Any]:
        """The voice setup service, or None when it is not wired up."""
        return getattr(self.app, "voice_setup_service", None)

    def _sync_setup_service_config(self) -> None:
        """Point the setup service at the engine/model the dropdowns show.

        Setup actions run immediately and are explicitly not part of Save,
        so they have to act on what is selected rather than what was last
        saved. Without this the service keeps answering for the previous
        engine — pressing Download after picking a different one re-checked
        the old model, found it cached, and reported instant success.
        """
        service = self._setup_service()
        if service is None:
            return
        try:
            saved = self.app.config_manager.get().voice
            pending = dataclasses.replace(
                saved,
                engine=self._selected_engine(),
                model_size=self._selected_model_size(),
                nemotron_latency_ms=self._selected_latency(),
                tts_enabled=self._selected_tts_enabled(),
                conversation_mode=self._selected_conversation_mode(),
            )
        except Exception:  # noqa: BLE001 — called before compose completes
            return
        self._use_config(pending)

    def _selected_engine(self) -> str:
        """Engine currently chosen in the dropdown, saved or not."""
        try:
            return engine_spec(str(self.query_one("#voice_engine", Select).value)).id
        except Exception:  # noqa: BLE001 — called before compose finishes
            return engine_spec(self.app.config_manager.get().voice.engine).id

    def _selected_latency(self) -> int:
        """Streaming chunk size currently chosen in the dropdown."""
        try:
            return int(self.query_one("#voice_latency", Select).value)
        except Exception:  # noqa: BLE001 — called before compose finishes
            return int(getattr(self.app.config_manager.get().voice,
                               "nemotron_latency_ms", 320) or 320)

    def _pending_model_label(self) -> str:
        """Name of the model the current dropdown selection would use."""
        from servonaut.services.voice_engines import model_label
        return model_label(
            self._selected_engine(),
            model_size=self._selected_model_size(),
            latency_ms=self._selected_latency(),
        )

    def _selected_tts_enabled(self) -> bool:
        """Spoken-replies switch state, saved or not.

        The inventory and cleanup paths track the switch rather than the
        saved value for the same reason the model rows track the
        dropdowns: they describe what the user is about to save.
        """
        try:
            return bool(self.query_one("#voice_tts_enabled", Switch).value)
        except Exception:  # noqa: BLE001 — called before compose finishes
            return bool(
                getattr(self.app.config_manager.get().voice, "tts_enabled", False)
            )

    def _selected_conversation_mode(self) -> bool:
        """Conversation-mode switch state, saved or not.

        Same stance as :meth:`_selected_tts_enabled`: inventory and
        cleanup describe what the user is about to save.
        """
        try:
            return bool(self.query_one("#voice_conversation_mode", Switch).value)
        except Exception:  # noqa: BLE001 — called before compose finishes
            return bool(
                getattr(
                    self.app.config_manager.get().voice, "conversation_mode", False
                )
            )

    def _selected_model_size(self) -> str:
        """The size currently chosen in the dropdown, saved or not.

        The readiness card tracks the dropdown rather than the saved value
        so picking a different size immediately shows whether *that* one
        needs downloading.
        """
        try:
            return str(self.query_one("#voice_model_size", Select).value)
        except Exception:  # noqa: BLE001 — called before compose finishes
            return self.app.config_manager.get().voice.model_size

    def _notify_chat_panels(self) -> None:
        """Tell any mounted chat panel that voice setup may have changed.

        Without this, a chat panel that was mounted while the feature was
        unusable keeps its greyed-out microphone until the app restarts,
        even though this panel now reports the feature ready.
        """
        # Walk the screen stack rather than calling ``app.query``: the app
        # node does not traverse into screens, so an app-level query finds
        # nothing even when a chat panel is mounted on the active screen.
        # The chat dock also usually lives on the screen *underneath* this
        # one, which an active-screen-only search would miss anyway.
        try:
            from servonaut.widgets.chat_panel import ChatPanel
            for screen in self.app.screen_stack:
                for panel in screen.query(ChatPanel):
                    panel.refresh_voice_affordance()
        except Exception:  # noqa: BLE001 — a chat panel is optional, never required
            logger.debug("Could not refresh a chat panel's mic state", exc_info=True)

    def _refresh_readiness(self, *, force: bool = False) -> None:
        """Re-probe and repaint the banner and requirement rows."""
        service = self._setup_service()
        if service is None:
            self._readiness_error = ""
            self._render_unavailable()
            return

        try:
            self._readiness = service.probe(force=force)
        except Exception as exc:  # noqa: BLE001 — a probe failure must not blank the panel
            reason = scrub_credentials(str(exc))
            logger.error("Voice readiness probe failed: %s", reason)
            self._readiness_error = reason
            self._render_unavailable(reason)
            return

        self._readiness_error = None
        self._render_banner()
        self._render_requirements()
        self._render_tts_requirements()
        self._render_vad_requirements()
        if force:
            # A forced re-probe follows a setup action or an explicit
            # re-check — exactly the moments a stale mic button matters.
            self._notify_chat_panels()

    def _render_unavailable(self, detail: str = "") -> None:
        """Show that setup cannot be inspected on this build."""
        try:
            banner = self.query_one("#voice_status_banner", Static)
        except Exception:
            return
        if detail:
            message = tr(
                "Voice setup is unavailable in this build. ({detail})",
                detail=escape(detail),
            )
        else:
            message = tr("Voice setup is unavailable in this build.")
        banner.update(f"[$text-warning]{message}[/$text-warning]")

    def _render_banner(self) -> None:
        """Summarise readiness in one line at the top of the panel."""
        if self._readiness_error is not None:
            self._render_unavailable(self._readiness_error)
            return
        readiness = self._readiness
        try:
            banner = self.query_one("#voice_status_banner", Static)
        except Exception:
            return

        if readiness is None:
            banner.update("")
            return

        enabled = self.query_one("#voice_enabled", Switch).value
        if readiness.is_ready and enabled:
            banner.update(
                tr("[$text-success]Ready — press the microphone in the chat panel, or ctrl+t.[/$text-success]")
            )
        elif readiness.is_ready:
            banner.update(
                tr("[$text-warning]Set up, but switched off. Enable it above and save.[/$text-warning]")
            )
        else:
            messages = {
                "packages": tr(
                    "[$text-warning]Not ready — the Python packages are not installed.[/$text-warning]"
                ),
                "portaudio": tr(
                    "[$text-warning]Not ready — the PortAudio system library is missing.[/$text-warning]"
                ),
                "device": tr("[$text-warning]Not ready — no microphone was detected.[/$text-warning]"),
                "model": tr(
                    "[$text-warning]Not ready — the speech model is not downloaded yet.[/$text-warning]"
                ),
            }
            banner.update(
                messages.get(readiness.next_step)
                or tr("[$text-warning]Not ready — setup is incomplete.[/$text-warning]")
            )

    def _render_requirements(self) -> None:
        """Rebuild the per-requirement rows and their action buttons."""
        readiness = self._readiness
        try:
            container = self.query_one("#voice_requirements", Vertical)
        except Exception:
            return
        if readiness is None:
            return

        service = self._setup_service()
        container.remove_children()

        # --- Python packages ---
        container.mount(
            self._requirement_row(
                tr("Python packages"),
                readiness.packages_ok,
                requirement_note(
                    "packages", readiness,
                    download_hint=(
                        service.packages_size_hint(self._selected_engine())
                        if service is not None else "~200 MB"
                    ),
                ),
            )
        )
        if service is not None and service.runtime_maintenance_available:
            self._render_runtime_actions(container, readiness)
        elif not readiness.packages_ok and service is not None:
            if service.package_install_available:
                container.mount(self._install_row())
            else:
                # Source checkouts own their dependencies. Packaged builds
                # require a complete managed runtime rather than an embedded
                # pip mutation.
                container.mount(
                    Static(
                        escape(service.manual_install_command()),
                        classes="voice-command",
                    )
                )
                if not service.runtime.is_frozen:
                    container.mount(
                        Horizontal(
                            Button(tr("Copy command"), id="voice_btn_copy_install"),
                            classes="voice-action-row",
                        )
                    )

        # --- PortAudio (system library, cannot be pip-installed) ---
        if readiness.packages_ok or not readiness.portaudio_ok:
            container.mount(
                self._requirement_row(
                    tr("PortAudio library"),
                    readiness.portaudio_ok,
                    requirement_note("portaudio", readiness),
                )
            )
            if not readiness.portaudio_ok and service is not None:
                container.mount(
                    Static(escape(service.portaudio_command()), classes="voice-command")
                )
                container.mount(
                    Horizontal(
                        Button(tr("Copy command"), id="voice_btn_copy_portaudio"),
                        classes="voice-action-row",
                    )
                )

        # --- Microphone ---
        container.mount(
            self._requirement_row(
                tr("Microphone"), readiness.device_ok, requirement_note("device", readiness)
            )
        )

        self._render_model_rows(container, service, readiness)

    def _render_model_rows(
        self, container: Vertical, service: Optional[Any], readiness: Any
    ) -> None:
        """Mount the selected model's row, the on-disk inventory and the model action.

        When the engine fetches its own weights on first use and nothing
        can fetch them ahead of time, the row says so instead of offering
        a download button that could not do anything.
        """
        engine_id = self._selected_engine()
        cached = bool(service and service.is_model_present_for(
            engine_id, model_size=self._selected_model_size(),
            latency_ms=self._selected_latency(),
        ))
        downloadable = service is None or service.can_download_model_for(engine_id)
        note = self._model_note(service, cached, downloadable)
        container.mount(self._requirement_row(self._pending_model_label(), cached, note))

        self._render_installed_models(container, service)

        if service is None or not readiness.packages_ok:
            return
        button = self._model_action(service, cached, downloadable)
        if button is not None:
            container.mount(Horizontal(button, classes="voice-action-row"))

    def _model_note(self, service: Optional[Any], cached: bool, downloadable: bool) -> str:
        """Note beside the selected model: its footprint, or what fetching it costs."""
        if service is None:
            return ""
        engine_id = self._selected_engine()
        size = self._selected_model_size()
        if cached:
            footprint = service.model_bytes_for(
                engine_id, model_size=size, latency_ms=self._selected_latency()
            )
            return tr("cached, {size} on disk", size=self._human_bytes(footprint))
        hint = service.download_size_hint_for(engine_id, model_size=size)
        if downloadable:
            return tr("{size} download", size=hint)
        return tr("{size}, downloads on first use", size=hint)

    def _model_action(self, service: Any, cached: bool, downloadable: bool) -> Optional[Button]:
        """Remove or download button for the selected model; none when neither applies."""
        if cached:
            return Button(tr("Remove model"), id="voice_btn_remove_model", variant="error")
        if not downloadable:
            return None
        hint = service.download_size_hint_for(
            self._selected_engine(), model_size=self._selected_model_size()
        )
        return Button(
            tr("Download model ({size})", size=hint),
            id="voice_btn_download",
            variant="primary",
        )

    @staticmethod
    def _install_row() -> Horizontal:
        """The package install button, stating its size first."""
        return Horizontal(
            Button(tr("Install packages (~200 MB)"), id="voice_btn_install", variant="primary"),
            classes="voice-action-row",
        )

    def _render_runtime_actions(self, container: Vertical, readiness: Any) -> None:
        """Install, update, repair or remove a voice runtime the app manages itself.

        The runtime's own account of its state is shown too: a damaged or
        outdated runtime would otherwise read like a plain missing install.
        """
        state = getattr(readiness, "runtime_state", "")
        if readiness.detail:
            container.mount(Static(escape(readiness.detail), classes="voice-command"))
        if state == "installing":
            return
        if not readiness.packages_ok and state != "broken":
            container.mount(self._install_row())
            return
        repair = (
            tr("Update voice runtime")
            if state == "update_available" else tr("Repair voice runtime")
        )
        container.mount(Horizontal(
            Button(repair, id="voice_btn_repair_runtime"),
            Button(tr("Remove voice runtime"), id="voice_btn_remove_runtime", variant="error"),
            classes="voice-action-row",
        ))

    def _render_tts_requirements(self) -> None:
        """Rebuild the spoken-replies readiness rows and their action button.

        Kept out of ``#voice_requirements`` deliberately: the dictation
        card describes voice input, and the synthesis stack has its own
        packages and model, so its rows live under the Spoken replies
        section they belong to.
        """
        readiness = self._readiness
        try:
            container = self.query_one("#voice_tts_requirements", Vertical)
        except Exception:  # noqa: BLE001 — called before compose completes
            return

        service = self._setup_service()
        container.remove_children()
        if readiness is None or service is None:
            return

        packages_ok = bool(getattr(readiness, "tts_packages_ok", False))
        container.mount(
            self._requirement_row(
                tr("Speech packages"),
                packages_ok,
                tts_package_note(packages_ok, service.tts_manual_install_command()),
            )
        )
        package_action = tts_package_action(packages_ok)
        if package_action is not None and service.package_install_available:
            label, button_id, variant = package_action
            # Mounted directly under the row it resolves, before the model
            # rows, so the first unmet requirement carries the first action.
            container.mount(
                Horizontal(
                    Button(label, id=button_id, variant=variant),
                    classes="voice-action-row",
                )
            )
        elif package_action is not None and service.runtime.is_frozen:
            container.mount(
                Static(
                    tr("Spoken replies are unavailable until this packaged runtime includes them."),
                    classes="voice-command",
                )
            )

        # Live check rather than the cached probe: a download finishing a
        # moment ago must flip this row without a forced re-probe.
        model_ok = bool(service.is_tts_model_present())
        container.mount(
            self._requirement_row(
                tr("Speech model"),
                model_ok,
                tts_model_note(
                    model_ok,
                    on_disk=service.tts_model_bytes() if model_ok else 0,
                    download_hint=service.tts_download_size_hint(),
                ),
            )
        )

        label, button_id, variant = tts_model_action(model_ok)
        container.mount(
            Horizontal(
                Button(label, id=button_id, variant=variant),
                classes="voice-action-row",
            )
        )

    def _render_vad_requirements(self) -> None:
        """Rebuild the conversation-mode readiness row and its action button.

        One row only: the loop's remaining prerequisites (packages,
        microphone, transcription and speech models) are already owned by
        the cards above — repeating them here would just say the same
        thing twice with staler wording.
        """
        readiness = self._readiness
        try:
            container = self.query_one("#voice_vad_requirements", Vertical)
        except Exception:  # noqa: BLE001 — called before compose completes
            return

        service = self._setup_service()
        container.remove_children()
        if readiness is None or service is None:
            return

        # Live check rather than the cached probe, mirroring the speech
        # model row: a download finishing a moment ago must flip this.
        model_ok = bool(service.is_vad_model_present())
        hint = service.vad_download_size_hint()
        container.mount(
            self._requirement_row(
                tr("Voice-detection model"),
                model_ok,
                tts_model_note(
                    model_ok,
                    on_disk=service.vad_model_bytes() if model_ok else 0,
                    download_hint=tr("{size} download — a small single file", size=hint),
                ),
            )
        )

        label, button_id, variant = vad_model_action(model_ok, hint)
        container.mount(
            Horizontal(
                Button(label, id=button_id, variant=variant),
                classes="voice-action-row",
            )
        )

    def _render_installed_models(self, container: Vertical, service: Optional[Any]) -> None:
        """List every model on disk so disk use is visible, not a surprise."""
        if service is None:
            return
        try:
            installed = service.installed_models(
                active_engine=self._selected_engine(),
                active_model_size=self._selected_model_size(),
                active_latency_ms=self._selected_latency(),
                active_tts_enabled=self._selected_tts_enabled(),
                active_conversation_mode=self._selected_conversation_mode(),
            )
        except Exception:  # noqa: BLE001 — inventory is informational
            logger.debug("Could not inventory voice models", exc_info=True)
            return
        if not installed:
            return

        total = sum(model.size_bytes for model in installed)
        container.mount(Static(
            trn(
                "On disk: {size} across {count} model(s)",
                "On disk: {size} across {count} model(s)",
                count=len(installed),
                size=escape(human_bytes(total)),
            ),
            classes="voice-section-header",
        ))
        for model in installed:
            suffix = f" [dim]{tr('(in use)')}[/dim]" if model.in_use else ""
            container.mount(Horizontal(
                Static(escape(model.label), classes="voice-req-label"),
                Static(
                    f"{escape(model.human_size)}{suffix}",
                    classes="voice-req-state",
                ),
                classes="voice-req-row",
            ))
        stale = [model for model in installed if not model.in_use]
        if stale:
            freed = human_bytes(sum(model.size_bytes for model in stale))
            container.mount(Horizontal(
                Button(
                    trn(
                        "Remove {count} unused ({size})",
                        "Remove {count} unused ({size})",
                        count=len(stale),
                        size=freed,
                    ),
                    id="voice_btn_prune",
                    variant="warning",
                ),
                classes="voice-action-row",
            ))

    def _requirement_row(self, label: str, ok: bool, note: str = "") -> Horizontal:
        """Build one 'requirement — state — note' row."""
        state = _OK if ok else _MISSING
        suffix = f"  [dim]{escape(note)}[/dim]" if note else ""
        return Horizontal(
            Static(escape(label), classes="voice-req-label"),
            Static(f"{state}{suffix}", classes="voice-req-state"),
            classes="voice-req-row",
        )

    @staticmethod
    def _human_bytes(size: int) -> str:
        """Render a byte count as a short human-readable string."""
        value = float(size)
        for unit in ("B", "KB", "MB", "GB"):
            if value < 1024 or unit == "GB":
                return f"{value:.0f} {unit}" if unit != "GB" else f"{value:.1f} GB"  # not-ui: unit symbol
            value /= 1024
        return f"{value:.1f} GB"  # not-ui: unit symbol

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Dispatch the setup action buttons.

        The base class owns ``save_{PANEL_ID}``; every other button in this
        panel is a setup action, so unrelated ids are left to bubble.
        """
        button_id = event.button.id or ""
        if button_id == "voice_btn_recheck":
            event.stop()
            self._refresh_readiness(force=True)
            self.app.notify(tr("Re-checked voice setup."), severity="information", markup=False)
        elif button_id == "voice_btn_install":
            event.stop()
            self._start_install()
        elif button_id == "voice_btn_repair_runtime":
            event.stop()
            self._start_runtime_action("repair")
        elif button_id == "voice_btn_remove_runtime":
            event.stop()
            self._start_runtime_action("remove")
        elif button_id == "voice_btn_download":
            event.stop()
            self._start_download()
        elif button_id == "voice_btn_remove_model":
            event.stop()
            self._remove_model()
        elif button_id == "voice_btn_tts_install":
            event.stop()
            self._start_tts_install()
        elif button_id == "voice_btn_tts_download":
            event.stop()
            self._start_tts_download()
        elif button_id == "voice_btn_tts_remove":
            event.stop()
            self._remove_tts_model()
        elif button_id == "voice_btn_vad_download":
            event.stop()
            self._start_vad_download()
        elif button_id == "voice_btn_vad_remove":
            event.stop()
            self._remove_vad_model()
        elif button_id == "voice_btn_prune":
            event.stop()
            self._offer_model_cleanup()
        elif button_id == "voice_btn_copy_install":
            event.stop()
            service = self._setup_service()
            if service is not None:
                self._copy(service.manual_install_command())
        elif button_id == "voice_btn_copy_portaudio":
            event.stop()
            service = self._setup_service()
            if service is not None:
                self._copy(service.portaudio_command())

    def _copy(self, text: str) -> None:
        """Put *text* on the clipboard, reporting honestly when that fails."""
        from servonaut.utils.platform_utils import copy_to_clipboard

        if copy_to_clipboard(text):
            self.app.notify(tr("Command copied to the clipboard."), severity="information", markup=False)
        else:
            self.app.notify(
                tr("Could not reach the clipboard. Run: {command}", command=text),
                severity="warning",
                markup=False,
            )

    def _show_download_progress(self, label: str, total: Optional[int] = None) -> None:
        """Reveal the progress row and set its label."""
        try:
            row = self.query_one("#voice_download_row", Vertical)
            text = self.query_one("#voice_download_label", Static)
            bar = self.query_one("#voice_download_bar", ProgressBar)
        except Exception:  # noqa: BLE001 — panel closed or not composed
            return
        row.remove_class("hidden")
        text.update(escape(label))
        # total=None renders an indeterminate bar, which is the honest
        # display for the batch engine's downloader — it reports nothing.
        bar.update(total=total, progress=0)

    def _hide_download_progress(self) -> None:
        """Hide the progress row once a download settles."""
        try:
            self.query_one("#voice_download_row", Vertical).add_class("hidden")
        except Exception:  # noqa: BLE001 — nothing to hide
            return

    def _on_download_progress(self, label: str, done: int, total: int) -> None:
        """Progress callback for the downloader; always runs on the event loop.

        Both setup services download on a worker thread and deliver each
        report back onto the loop, so widgets may be touched here.
        """
        self._render_download_progress(label, done, total)

    def _render_download_progress(self, label: str, done: int, total: int) -> None:
        """Repaint the progress row."""
        try:
            text = self.query_one("#voice_download_label", Static)
            bar = self.query_one("#voice_download_bar", ProgressBar)
        except Exception:  # noqa: BLE001 — panel closed mid-download
            return
        if total:
            progress = tr(
                "{label} — {done} of {total}",
                label=label,
                done=human_bytes(done),
                total=human_bytes(total),
            )
            text.update(escape(progress))
            bar.update(total=total, progress=done)
        else:
            text.update(escape(f"{label} — {human_bytes(done)}" if done else label))
            bar.update(total=None)

    def _start_install(self) -> None:
        """Install the voice packages in a worker."""
        service = self._setup_service()
        if service is None or self._busy:
            return
        self._sync_setup_service_config()
        self._busy = True
        self._set_actions_enabled(False)
        self.app.notify(
            tr("Installing voice packages — this can take a few minutes."),
            severity="information",
            markup=False,
        )
        self._run_app_worker(self._do_install(service), "voice_install")

    async def _do_install(self, service: Any) -> None:
        """Worker: run the package install and repaint the card."""
        try:
            success, message = await service.install_packages(
                progress=self._on_install_progress
            )
        except Exception as exc:  # noqa: BLE001 — the installer surface is broad
            reason = scrub_credentials(str(exc))
            logger.error("Voice package install raised: %s", reason)
            success, message = False, tr("Install failed: {reason}", reason=reason)
        finally:
            self._busy = False

        self._hide_download_progress()
        self.app.notify(
            message,
            severity="information" if success else "error",
            markup=False,
        )
        self._refresh_readiness(force=True)
        self._set_actions_enabled(True)

    def _on_install_progress(self, label: str, done: int, total: int) -> None:
        """Progress callback for installs, reported in steps rather than bytes.

        The setup service delivers it on the event loop. The row appears
        only once a report arrives, so an installer that reports nothing
        leaves the card as it was.
        """
        try:
            row = self.query_one("#voice_download_row", Vertical)
            text = self.query_one("#voice_download_label", Static)
            bar = self.query_one("#voice_download_bar", ProgressBar)
        except Exception:  # noqa: BLE001 — panel closed mid-install
            return
        row.remove_class("hidden")
        text.update(escape(label))
        bar.update(total=total or None, progress=done)

    def _start_runtime_action(self, action: str) -> None:
        """Repair or remove the managed voice runtime in a worker."""
        service = self._setup_service()
        if service is None or self._busy:
            return
        self._busy = True
        self._set_actions_enabled(False)
        started = (
            tr("Repairing the voice runtime.")
            if action == "repair" else tr("Removing the voice runtime.")
        )
        self.app.notify(started, severity="information", markup=False)
        self._run_app_worker(self._do_runtime_action(service, action), f"voice_runtime_{action}")

    async def _do_runtime_action(self, service: Any, action: str) -> None:
        """Worker: repair or remove the voice runtime and repaint the card."""
        try:
            if action == "repair":
                result = await service.repair_runtime(progress=self._on_install_progress)
            else:
                result = await service.remove_runtime()
            success, message = result
        except Exception as exc:  # noqa: BLE001 — UI boundary; must never end the app
            reason = scrub_credentials(str(exc))
            logger.error("Voice runtime %s raised: %s", action, reason)
            success = False
            if action == "repair":
                message = tr("Voice runtime repair failed: {reason}", reason=reason)
            else:
                message = tr("Voice runtime remove failed: {reason}", reason=reason)
        finally:
            self._busy = False

        self._hide_download_progress()
        self.app.notify(
            message,
            severity="information" if success else "error",
            markup=False,
        )
        self._refresh_readiness(force=True)
        self._set_actions_enabled(True)

    def _start_tts_install(self) -> None:
        """Install the spoken-replies packages in a worker."""
        service = self._setup_service()
        if service is None or self._busy:
            return
        self._sync_setup_service_config()
        self._busy = True
        self._set_actions_enabled(False)
        self.app.notify(
            tr("Installing speech packages — this can take a few minutes."),
            severity="information",
            markup=False,
        )
        self._run_app_worker(self._do_tts_install(service), "voice_tts_install")

    async def _do_tts_install(self, service: Any) -> None:
        """Worker: run the speech-package install and repaint the card."""
        try:
            success, message = await service.install_tts_packages(
                progress=self._on_install_progress
            )
        except Exception as exc:  # noqa: BLE001 — the installer surface is broad
            reason = scrub_credentials(str(exc))
            logger.error("Speech package install raised: %s", reason)
            success, message = False, tr("Install failed: {reason}", reason=reason)
        finally:
            self._busy = False

        self._hide_download_progress()
        self.app.notify(
            message,
            severity="information" if success else "error",
            markup=False,
        )
        self._refresh_readiness(force=True)
        self._set_actions_enabled(True)

    def _start_download(self) -> None:
        """Download the selected model in a worker."""
        service = self._setup_service()
        if service is None or self._busy:
            return
        # The service must be looking at the dropdown selection before the
        # download starts, or it fetches the previously saved engine's model.
        self._sync_setup_service_config()
        size = self._selected_model_size()
        engine_id = self._selected_engine()
        label = self._pending_model_label()
        hint = service.download_size_hint_for(engine_id, model_size=size)
        self._busy = True
        self._set_actions_enabled(False)
        self._show_download_progress(tr("Starting {model} ({size})", model=label, size=hint))
        self.app.notify(
            tr("Downloading {model} ({size}).", model=label, size=hint),
            severity="information",
            markup=False,
        )
        self.run_worker(
            self._do_download(service, size),
            name="voice_download",
            group="voice_setup",
            exclusive=False,
        )

    async def _do_download(self, service: Any, size: str) -> None:
        """Worker: fetch the model weights and repaint the card."""
        try:
            success, message = await service.download_model(
                size, progress=self._on_download_progress
            )
        except asyncio.CancelledError:
            self._notify_stopped(
                tr("The model download stopped before it finished; start it again from Settings.")
            )
            raise
        except Exception as exc:  # noqa: BLE001 — hub/network/disk errors
            reason = scrub_credentials(str(exc))
            logger.error("Voice model download raised: %s", reason)
            success, message = False, tr("Download failed: {reason}", reason=reason)
        finally:
            self._busy = False

        self._hide_download_progress()
        self.app.notify(
            message,
            severity="information" if success else "error",
            markup=False,
        )
        self._refresh_readiness(force=True)
        self._set_actions_enabled(True)

    def _start_tts_download(self) -> None:
        """Download the speech-synthesis model in a worker."""
        service = self._setup_service()
        if service is None or self._busy:
            return
        hint = service.tts_download_size_hint()
        self._busy = True
        self._set_actions_enabled(False)
        self._show_download_progress(tr("Starting speech model ({size})", size=hint))
        self.app.notify(
            tr("Downloading the speech model ({size}).", size=hint),
            severity="information",
            markup=False,
        )
        self.run_worker(
            self._do_tts_download(service),
            name="voice_tts_download",
            group="voice_setup",
            exclusive=False,
        )

    async def _do_tts_download(self, service: Any) -> None:
        """Worker: fetch the speech model and repaint both readiness cards."""
        try:
            success, message = await service.download_tts_model(
                progress=self._on_download_progress
            )
        except asyncio.CancelledError:
            self._notify_stopped(
                tr("The speech model download stopped before it finished; start it again from Settings.")
            )
            raise
        except Exception as exc:  # noqa: BLE001 — network/disk errors vary widely
            reason = scrub_credentials(str(exc))
            logger.error("Speech model download raised: %s", reason)
            success, message = False, tr("Download failed: {reason}", reason=reason)
        finally:
            self._busy = False

        self._hide_download_progress()
        self.app.notify(
            message,
            severity="information" if success else "error",
            markup=False,
        )
        self._refresh_readiness(force=True)
        self._set_actions_enabled(True)

    def _start_vad_download(self) -> None:
        """Download the voice-activity model in a worker."""
        service = self._setup_service()
        if service is None or self._busy:
            return
        hint = service.vad_download_size_hint()
        self._busy = True
        self._set_actions_enabled(False)
        self._show_download_progress(tr("Starting voice-detection model ({size})", size=hint))
        self.app.notify(
            tr("Downloading the voice-detection model ({size}).", size=hint),
            severity="information",
            markup=False,
        )
        self.run_worker(
            self._do_vad_download(service),
            name="voice_vad_download",
            group="voice_setup",
            exclusive=False,
        )

    async def _do_vad_download(self, service: Any) -> None:
        """Worker: fetch the voice-activity model and repaint the cards."""
        try:
            success, message = await service.download_vad_model(
                progress=self._on_download_progress
            )
        except asyncio.CancelledError:
            self._notify_stopped(
                tr(
                    "The voice-detection model download stopped before it finished; "
                    "start it again from Settings."
                )
            )
            raise
        except Exception as exc:  # noqa: BLE001 — network/disk errors vary widely
            reason = scrub_credentials(str(exc))
            logger.error("Voice-detection model download raised: %s", reason)
            success, message = False, tr("Download failed: {reason}", reason=reason)
        finally:
            self._busy = False

        self._hide_download_progress()
        self.app.notify(
            message,
            severity="information" if success else "error",
            markup=False,
        )
        self._refresh_readiness(force=True)
        self._set_actions_enabled(True)

    def _notify_stopped(self, message: str) -> None:
        """Say that an action stopped part-way because Settings closed or the app exited."""
        try:
            self.app.notify(
                message,
                severity="warning",
                markup=False,
            )
        except Exception:  # noqa: BLE001 — the app may already be shutting down
            logger.debug("Could not report a stopped voice setup action", exc_info=True)

    def _remove_vad_model(self) -> None:
        """Delete the voice-activity model from disk."""
        self._remove_model_by_engine(
            "silero-vad", tr("The voice-detection model is not on disk.")
        )

    def _remove_tts_model(self) -> None:
        """Delete the speech-synthesis model from disk."""
        self._remove_model_by_engine(
            "kokoro", tr("The speech model is not on disk.")
        )

    def _remove_model_by_engine(self, engine: str, absent_message: str) -> None:
        """Delete the installed model for *engine*, reporting the outcome.

        Shared by the synthesis and voice-detection removal buttons so the
        next model type does not clone a third copy of this flow.
        """
        service = self._setup_service()
        if service is None or self._busy:
            return
        removed = False
        try:
            for model in service.installed_models():
                if model.engine == engine:
                    success, message = service.remove_installed(model)
                    self.app.notify(
                        message,
                        severity="information" if success else "error",
                        markup=False,
                    )
                    removed = True
                    break
        except Exception:  # noqa: BLE001 — an inventory failure is not a crash
            logger.debug("Could not inventory voice models", exc_info=True)
        if not removed:
            # The requested end state already holds; say so rather than
            # failing silently.
            self.app.notify(
                absent_message,
                severity="information",
                markup=False,
            )
        self._refresh_readiness(force=True)

    def _remove_model(self) -> None:
        """Delete the cached weights for the selected size."""
        service = self._setup_service()
        if service is None or self._busy:
            return
        size = self._selected_model_size()
        success, message = service.remove_model(size)
        self.app.notify(
            message,
            severity="information" if success else "error",
            markup=False,
        )
        self._refresh_readiness(force=True)

    def _set_actions_enabled(self, enabled: bool) -> None:
        """Enable or disable every setup button while an action runs."""
        for button in self.query(".voice-action-row Button"):
            button.disabled = not enabled

    # ------------------------------------------------------------------
    # Change handlers
    # ------------------------------------------------------------------

    def on_input_changed(self, event: Input.Changed) -> None:
        """Refresh the dirty marker on any Input change."""
        self._dirty_watch()

    def on_select_changed(self, event: Select.Changed) -> None:
        """Refresh the dirty marker, and the model row for the new size."""
        self._dirty_watch()
        if event.select.id == "voice_engine":
            # A different engine means different packages and a different
            # model, so the whole card is re-derived, not just one row.
            self._sync_engine_rows()
            self._sync_setup_service_config()
            self._refresh_readiness(force=True)
        elif event.select.id in ("voice_model_size", "voice_latency"):
            self._sync_setup_service_config()
            # The card tracks the dropdowns, so switching must repaint the
            # model row even though nothing has been saved yet.
            self._render_requirements()
            self._render_banner()

    def on_switch_changed(self, event: Switch.Changed) -> None:
        """Refresh the dirty marker and the banner's enabled/disabled wording."""
        self._dirty_watch()
        if event.switch.id == "voice_enabled":
            self._render_banner()
        elif event.switch.id == "voice_tts_enabled":
            # The installed-models inventory tags the speech model "in
            # use" from this switch, so flipping it must repaint the
            # cards even though nothing has been saved yet.
            self._render_requirements()
            self._render_tts_requirements()
            # has_focus separates a user flip from load() setting the
            # value programmatically — only the former earns a focus jump.
            if event.value and event.switch.has_focus:
                self._focus_first_tts_action()
        elif event.switch.id == "voice_conversation_mode":
            # The installed-models inventory tags the voice-detection
            # model "in use" from this switch, so flipping it must
            # repaint the cards even though nothing has been saved yet.
            self._render_requirements()
            self._render_vad_requirements()

    def _focus_first_tts_action(self) -> None:
        """Move focus to the first unmet-requirement action after opt-in.

        Flipping the switch on says "I want this"; landing focus on the
        install (or, that satisfied, the download) button makes the next
        press the next step instead of a hunt through the card.
        """
        for button_id in ("#voice_btn_tts_install", "#voice_btn_tts_download"):
            try:
                self.query_one(button_id, Button).focus()
                return
            except Exception:  # noqa: BLE001 — requirement already satisfied
                continue
