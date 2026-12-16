"""Local review, execution, and recovery for disposable Hetzner servers."""

import json
import sys
from datetime import datetime, timezone

from servonaut.cli.prompting import ctrl_c_interrupts
from servonaut.services.accounts import AccountUnavailableError
from servonaut.services.hetzner_service import HetznerError, HetznerNotConfiguredError, HetznerSDKMissingError
from servonaut.utils.markup import single_line_text


def add_cleanup_parsers(subcommands, account_parser):
    cleanup = subcommands.add_parser('cleanup', help='Review and clean up explicitly disposable servers.')
    commands = cleanup.add_subparsers(dest='cleanup_command', required=True)
    for name, help_text in (
        ('preview', 'Verify candidates and save a scoped review.'),
        ('apply', 'Apply the saved review to its reviewed server IDs.'),
        ('status', 'Read the per-server state and reconcile missing servers.'),
        ('resume', 'Review the unattempted servers in an interrupted or expired review.'),
    ):
        command = commands.add_parser(name, parents=[account_parser], help=help_text)
        command.add_argument('--json', action='store_true', help='Emit structured JSON.')
        if name != 'preview':
            command.add_argument('plan_id', metavar='REVIEW_ID')
        if name in ('apply', 'resume'):
            command.add_argument('--confirm', metavar='CONFIRMATION', help='Exact confirmation from the review.')


def _print_review(result, is_json, *, out=None):
    out = out or sys.stdout
    if is_json:
        print(json.dumps(result, indent=2), file=out)
        return
    print(f"Hetzner project {single_line_text(result['account'])}", file=out)
    if 'plan_id' in result:
        print(f"Review {result['plan_id']}", file=out)
    for key in ('candidates', 'skipped', 'results'):
        if key not in result:
            continue
        print(key.capitalize(), file=out)
        if not result[key]:
            print("  (none)", file=out)
        for row in result[key]:
            name = single_line_text(row['name'])
            reason = row.get('reason', '').replace('_', ' ')
            action = f"action {row['action_id']}" if row.get('action_id') is not None else ''
            parts = (str(row['id']), name, row.get('status', ''), reason, action)
            print('  ' + ' | '.join(part for part in parts if part), file=out)
    if 'confirmation' in result:
        print(f"Confirmation {result['confirmation']}", file=out)
        expires = datetime.fromtimestamp(result['expires_at'], timezone.utc)
        print(f"Expires {expires:%Y-%m-%d %H:%M:%S UTC}", file=out)


def _apply(service, args, run, is_terminal, review=None):
    confirmation = args.confirm
    if confirmation is None and review is None:
        review = run(service.get_disposable_cleanup_status(args.plan_id))
    if confirmation is None:
        _print_review(review, args.json, out=sys.stderr)
        if not is_terminal():
            print('Pass --confirm with the exact confirmation from your review.', file=sys.stderr)
            return 3
        print('Enter the confirmation from your review to delete the listed candidates. ', end='', file=sys.stderr, flush=True)
        try:
            with ctrl_c_interrupts():
                confirmation = input().strip()
        except (EOFError, KeyboardInterrupt):
            return 3
    result = run(service.apply_disposable_cleanup(args.plan_id, confirmation=confirmation))
    _print_review(result, args.json)
    return _result_code(result, applying=True)


def _result_code(result, *, applying=False):
    incomplete = {'unknown', 'failed', 'ready'} if applying else {'unknown', 'failed'}
    return int(any(item['status'] in incomplete for item in result.get('results', ())))


def run_cleanup(args):
    from servonaut.cli.hetzner import _build_service, _run_async, _stdin_is_terminal

    try:
        service = _build_service(args.account)
        if args.cleanup_command == 'preview':
            result = _run_async(service.prepare_disposable_cleanup())
        elif args.cleanup_command == 'status':
            result = _run_async(service.get_disposable_cleanup_status(args.plan_id))
        elif args.cleanup_command == 'resume' and args.confirm is None:
            result = _run_async(service.prepare_disposable_cleanup_resume(args.plan_id))
            if 'confirmation' in result and _stdin_is_terminal():
                return _apply(service, args, _run_async, _stdin_is_terminal, result)
        else:
            return _apply(service, args, _run_async, _stdin_is_terminal)
    except (AccountUnavailableError, HetznerNotConfiguredError, HetznerSDKMissingError) as exc:
        print(f'Cleanup error: {single_line_text(str(exc))}', file=sys.stderr)
        return 2
    except HetznerError as exc:
        print(f'Cleanup error: {exc}', file=sys.stderr)
        return 1
    _print_review(result, args.json)
    return _result_code(result)
