"""Pure per-pane rules of the Files screen."""
import pytest

from servonaut.screens.files_ends import (
    STATE_CONNECTED, STATE_CONNECTING, STATE_FAILED, PaneEnd, arrow,
    bytes_crossing_text, context_side, offers_local, other_side,
    overall_state, same_or_nested, title_names, transfer_kind,
)
from servonaut.utils.formatting import format_file_size

SRV = {'id': 'db-1'}


def _ends(left_server, right_server):
    return {
        'local': PaneEnd('local', SRV if left_server else None),
        'remote': PaneEnd('remote', SRV if right_server else None),
    }


def test_offers_local_rules():
    ends = _ends(False, True)
    assert offers_local(ends, 'local') is True   # other pane is a server
    assert offers_local(ends, 'remote') is False  # other pane is local
    ends = _ends(True, False)
    assert offers_local(ends, 'remote') is True
    assert offers_local(ends, 'local') is False
    ends = _ends(True, True)
    assert offers_local(ends, 'local') and offers_local(ends, 'remote')


def test_context_side():
    assert context_side(_ends(True, True), 'local') == 'local'
    assert context_side(_ends(False, True), 'local') == 'remote'
    assert context_side(_ends(True, False), 'remote') == 'local'
    assert other_side('local') == 'remote' and other_side('remote') == 'local'


def test_overall_state():
    ends = _ends(True, True)
    assert overall_state(ends) == STATE_CONNECTED
    ends['remote'].state = STATE_FAILED
    assert overall_state(ends) == STATE_FAILED
    ends['local'].state = STATE_CONNECTING
    assert overall_state(ends) == STATE_CONNECTING
    local = _ends(False, True)
    local['local'].state = STATE_CONNECTING  # a local end never counts
    assert overall_state(local) == STATE_CONNECTED


def test_failed_needs_no_connection():
    end = PaneEnd('remote', SRV, state=STATE_FAILED)
    assert end.failed
    end.conn = object()
    assert not end.failed


def test_transfer_kind():
    local, a, b = PaneEnd('local'), PaneEnd('local', SRV), PaneEnd('remote', SRV)
    assert transfer_kind(local, b, '', 'x') == 'upload'
    assert transfer_kind(b, local, 'x', '') == 'download'
    assert transfer_kind(a, b, 'x', 'x') == 'in_place'
    assert transfer_kind(a, b, 'x', 'y') == 'relay'
    with pytest.raises(ValueError):
        transfer_kind(local, PaneEnd('remote'), '', '')


def test_arrow_and_title():
    assert arrow('local') == '→' and arrow('remote') == '←'
    assert title_names('db-1', 'web-1') == 'db-1 ⇄ web-1'


@pytest.mark.parametrize('source,target,expected', [
    ('/a/b', '/a', True),
    ('/a/b', '/a/b', True),
    ('/a/b', '/a/b/c', True),
    ('/a/b', '/a/bc', False),
    ('/a/b', '/x', False),
    ('/a/b/', '/a/b/c/d', True),
])
def test_same_or_nested(source, target, expected):
    assert same_or_nested(source, target) is expected


def test_bytes_crossing_text():
    total = int(2.2 * 1024 ** 3)
    assert format_file_size(total) == '2.2 GB'
    assert bytes_crossing_text(total, True) == (
        'About 2.2 GB down and 2.2 GB up cross this computer.')
    assert bytes_crossing_text(None, True) == (
        'The data crosses this computer (size unknown).')
    assert bytes_crossing_text(5, False) == (
        'Nothing crosses this computer: the server moves it itself.')
