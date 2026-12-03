"""SGR parsing for Console lines."""
from __future__ import annotations

import time

import pytest

from servonaut.utils.ansi_sgr import (
    MAX_SGR_PARAMS,
    MAX_SPANS_PER_LINE,
    SgrColour,
    SgrStyle,
    contrast_ratio,
    parse_sgr_line,
    remap_spans,
)
from servonaut.utils.markup import inert_text
from servonaut.utils.output_filter import strip_ansi

ESC = "\x1b"


def _style(text):
    _, spans = parse_sgr_line(text)
    assert len(spans) == 1
    return spans[0][2]


def test_basic_foreground_and_background():
    style = _style(f"{ESC}[31;42mx")
    assert style.foreground == SgrColour("basic", (1,))
    assert style.background == SgrColour("basic", (2,))


def test_bright_colours():
    style = _style(f"{ESC}[91;107mx")
    assert style.foreground == SgrColour("basic", (9,))
    assert style.background == SgrColour("basic", (15,))


def test_256_colours():
    style = _style(f"{ESC}[38;5;200;48;5;5mx")
    assert style.foreground == SgrColour("indexed", (200,))
    assert style.background == SgrColour("basic", (5,))


def test_rgb_colours():
    style = _style(f"{ESC}[38;2;1;2;3;48;2;4;5;6mx")
    assert style.foreground == SgrColour("rgb", (1, 2, 3))
    assert style.background == SgrColour("rgb", (4, 5, 6))


def test_invalid_extended_colours_ignored():
    assert parse_sgr_line(f"{ESC}[38;5;300mx")[1] == ()
    assert parse_sgr_line(f"{ESC}[38;2;1;2;999mx")[1] == ()


def test_flags_and_off_codes():
    assert _style(f"{ESC}[1;2;3;4mx") == SgrStyle(bold=True, dim=True, italic=True, underline=True)
    assert _style(f"{ESC}[1;2;3;4;22;23mx") == SgrStyle(underline=True)
    assert parse_sgr_line(f"{ESC}[1;22mx")[1] == ()
    assert parse_sgr_line(f"{ESC}[4;24mx")[1] == ()


def test_default_colour_codes():
    assert parse_sgr_line(f"{ESC}[31;39;41;49mx")[1] == ()


def test_unsupported_codes_ignored():
    assert parse_sgr_line(f"{ESC}[5;8;9mhidden")[1] == ()


def test_reset_and_empty_reset():
    assert parse_sgr_line(f"{ESC}[1mx{ESC}[0my")[1] == ((0, 1, SgrStyle(bold=True)),)
    assert parse_sgr_line(f"{ESC}[1mx{ESC}[my")[1] == ((0, 1, SgrStyle(bold=True)),)


def test_span_offsets():
    plain, spans = parse_sgr_line(f"ab{ESC}[31mcd{ESC}[0mef{ESC}[1mgh")
    assert plain == "abcdefgh"
    assert spans == (
        (2, 4, SgrStyle(foreground=SgrColour("basic", (1,)))),
        (6, 8, SgrStyle(bold=True)),
    )


def test_equal_neighbours_merge():
    _, spans = parse_sgr_line(f"{ESC}[1ma{ESC}[1mb")
    assert spans == ((0, 2, SgrStyle(bold=True)),)


@pytest.mark.parametrize("raw", [
    f"a{ESC}[2Kb", f"a{ESC}[1Ab", f"a{ESC}]0;title\x07b",
    f"a{ESC}(Bb", f"a{ESC}]8;;http://x{ESC}\\b{ESC}]8;;{ESC}\\c",
])
def test_other_sequences_dropped(raw):
    plain, spans = parse_sgr_line(raw)
    assert spans == ()
    assert ESC not in plain
    assert plain.startswith("a")


def test_osc8_link_text_stays_and_keeps_style():
    plain, spans = parse_sgr_line(f"{ESC}[31m{ESC}]8;;http://x\x07link{ESC}]8;;\x07")
    assert plain == "link"
    assert spans == ((0, 4, SgrStyle(foreground=SgrColour("basic", (1,)))),)


@pytest.mark.parametrize("raw", [
    f"{ESC}{ESC}[0m[31m", "\x9b31mred", f"a{ESC}]0;unterminated",
    f"\r{ESC}[0m\n", ESC, "a\x00b\x07c\x7f", "", f"{ESC}[31m\r\n{ESC}[0m",
    f"{ESC}[{ESC}[31mm",
])
def test_plain_text_invariant(raw):
    plain, _ = parse_sgr_line(raw)
    assert plain == inert_text(strip_ansi(raw))
    assert "\x1b" not in plain and "\x9b" not in plain


def test_span_bound():
    raw = "".join(f"{ESC}[{31 + i % 2}mx{ESC}[0m " for i in range(MAX_SPANS_PER_LINE + 50))
    plain, spans = parse_sgr_line(raw)
    assert len(spans) == MAX_SPANS_PER_LINE
    assert plain == inert_text(strip_ansi(raw))


def test_param_bound():
    many = ";".join(["1"] * (MAX_SGR_PARAMS + 1))
    assert parse_sgr_line(f"{ESC}[{many}mx")[1] == ()
    ok = ";".join(["1"] * MAX_SGR_PARAMS)
    assert len(parse_sgr_line(f"{ESC}[{ok}mx")[1]) == 1


def test_no_carry_over_between_calls():
    parse_sgr_line(f"{ESC}[31mred")
    assert parse_sgr_line("plain")[1] == ()


BOLD = SgrStyle(bold=True)


def test_remap_unchanged():
    spans = ((0, 2, BOLD),)
    assert remap_spans(spans, "ab", "ab") is spans


def test_remap_middle_replacement_keeps_and_shifts():
    result = remap_spans(((0, 11, BOLD),), "aa web-1 zz", "aa *** zz")
    assert result == ((0, 3, BOLD), (6, 9, BOLD))


def test_remap_covered_span_dropped():
    assert remap_spans(((4, 7, BOLD),), "aa web-1 zz", "aa XXXXXXXXXX zz") == ()


def test_remap_shorter_and_longer():
    spans = ((0, 4, BOLD), (10, 12, BOLD))
    assert remap_spans(spans, "abcd ---- yz", "abcd yz") == ((0, 4, BOLD), (5, 7, BOLD))
    assert remap_spans(((0, 4, BOLD), (10, 12, BOLD)), "abcd ---- yz", "abcd -------- yz") == (
        (0, 4, BOLD), (14, 16, BOLD),
    )


def test_contrast_ratio():
    assert contrast_ratio((0, 0, 0), (255, 255, 255)) == pytest.approx(21.0)
    assert contrast_ratio((10, 20, 30), (10, 20, 30)) == pytest.approx(1.0)


def test_oversized_parameter_is_ignored_not_fatal():
    text = f"{ESC}[" + "9" * 5000 + "mboom"
    plain, spans = parse_sgr_line(text)
    assert plain == inert_text(strip_ansi(text))
    assert spans == ()


RED = SgrColour("basic", (1,))


def test_remap_drops_colour_over_the_part_a_placeholder_shares_with_the_real_value():
    before, after = "ip 10.1.2.3 up", "ip 10.0.0.1 up"
    spans = ((0, len(before), SgrStyle(foreground=RED)),)
    result = remap_spans(spans, before, after)
    assert result == ((0, 3, SgrStyle(foreground=RED)), (11, 14, SgrStyle(foreground=RED)))
    covered = {i for start, end, _ in result for i in range(start, end)}
    assert not covered & set(range(3, 11))


def test_remap_keeps_colour_before_and_after_the_redacted_token():
    before, after = "a web-1.example.com b", "a web-9.example.com b"
    spans = ((0, 2, BOLD), (len(before) - 2, len(before), BOLD))
    assert remap_spans(spans, before, after) == spans


def test_remap_widening_stops_at_a_boundary_character():
    before, after = "k=10.1.2.3;x", "k=10.0.0.1;x"
    result = remap_spans(((0, 12, BOLD),), before, after)
    assert result == ((0, 2, BOLD), (10, 12, BOLD))


def test_reverse_on_and_off():
    assert _style(f"{ESC}[7mx").reverse is True
    plain, spans = parse_sgr_line(f"{ESC}[7ma{ESC}[27mb")
    assert plain == "ab"
    assert spans == ((0, 1, SgrStyle(reverse=True)),)


def test_reset_clears_reverse():
    plain, spans = parse_sgr_line(f"{ESC}[7;1ma{ESC}[0mb")
    assert spans == ((0, 1, SgrStyle(bold=True, reverse=True)),)


# Generous for slow CI runners under coverage: the old quadratic patterns needed
# seconds at 20,000 characters and would need minutes at this size.
LINEAR_TIME_BOUND_SECONDS = 10.0


def _bounded(function, text):
    started = time.perf_counter()
    result = function(text)
    assert time.perf_counter() - started < LINEAR_TIME_BOUND_SECONDS
    return result


N = 200_000
HOSTILE_INPUTS = {
    "c1_osc_then_sos": ("\x9d" * N + "\x1bX", ""),
    "osc_openers": ("\x1b]" * N, ""),
    "osc_long_body_then_sos": ("\x1b]" + "a" * N + "\x1bX", ""),
    "csi_openers": ("\x1b[" * N, "\x1b[" * N),
    "csi_long_params": ("\x1b[" + "1;" * N + "X", ""),
    "mix": ("\x1b]0;t\x07\x1b[31mab\x1bP1\x1b\\\x9d" * (N // 12), "ab" * (N // 12)),
}


@pytest.mark.parametrize("name", sorted(HOSTILE_INPUTS))
def test_hostile_inputs_are_stripped_in_linear_time(name):
    text, expected = HOSTILE_INPUTS[name]
    assert _bounded(strip_ansi, text) == expected
    plain, spans = _bounded(parse_sgr_line, text)
    assert plain == inert_text(expected)
    assert len(spans) <= 256


@pytest.mark.parametrize(
    "text",
    [
        f"a{ESC}P0;1;q#0;2;0;0;0" + "~" * 50 + f"{ESC}\\b",
        "a\x90" + "~-$" * 20 + "\x9cb",
        f"a{ESC}Xsos{ESC}\\b",
        f"a{ESC}^pm\x9cb",
        f"a{ESC}_apc{ESC}\\b",
        "a\x98sos\x9cb",
        "a\x9epm\x9cb",
        "a\x9fapc\x9cb",
    ],
)
def test_dcs_sos_pm_apc_strings_are_dropped_up_to_their_terminator(text):
    assert strip_ansi(text) == "ab"
    assert parse_sgr_line(text)[0] == "ab"


@pytest.mark.parametrize("opener", [f"{ESC}P", f"{ESC}X", f"{ESC}^", f"{ESC}_", "\x90", "\x98", "\x9e", "\x9f"])
def test_unterminated_strings_run_to_the_end_of_the_line(opener):
    assert strip_ansi(f"keep{opener}" + "q" * 1000) == "keep"


def test_an_introducer_aborts_an_unterminated_string_and_starts_the_next_sequence():
    assert strip_ansi(f"a{ESC}Pjunk{ESC}[31mred") == "ared"
    plain, spans = parse_sgr_line(f"a{ESC}]0;title{ESC}[31mred")
    assert plain == "ared"
    assert spans == ((1, 4, SgrStyle(foreground=RED)),)


def test_bel_ends_an_osc_but_not_a_dcs():
    assert strip_ansi(f"a{ESC}]0;t\x07b") == "ab"
    assert strip_ansi(f"a{ESC}Pdata\x07more{ESC}\\b") == "ab"
