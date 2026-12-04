"""Keys for AWS create and object storage, and the buttons left without one."""

from __future__ import annotations

from tests.button_key_rows import KeyRow

_CREATE = "servonaut.screens.aws_create:AWSCreateScreen"
_STORAGE = "servonaut.screens.object_storage:ObjectStorageScreen"
_IP_BAN = "servonaut.screens.ip_ban:IPBanScreen"

ROWS = [
    KeyRow(_CREATE, "btn_aws_create_submit", "ctrl+s"),
    KeyRow(_CREATE, "btn_aws_refresh_keys", "r"),
    KeyRow(_STORAGE, "btn_s3_new_bucket", "n"),
    KeyRow(_STORAGE, "btn_s3_upload", "U"),
    KeyRow(_STORAGE, "btn_s3_download", "w"),
    KeyRow(_STORAGE, "btn_s3_copy", "c"),
    KeyRow(_STORAGE, "btn_s3_move", "m"),
    KeyRow(_STORAGE, "btn_s3_share", "s"),
    KeyRow(_IP_BAN, "btn_ban", "b"),
    KeyRow(_IP_BAN, "btn_unban", "u"),
    # Escape closes the open form, so every form's Cancel/Close shows it.
    *(
        KeyRow(_STORAGE, button_id, "escape", action="back")
        for button_id in (
            "btn_s3_cancel_bucket", "btn_s3_cancel_upload", "btn_s3_cancel_download",
            "btn_s3_cancel_copy", "btn_s3_cancel_move", "btn_s3_close_url",
        )
    ),
]

_NO_CONFIRM = "acts at once and may overwrite or delete the source, no confirm"
KEYLESS: dict[tuple[str, str], str] = {
    (_STORAGE, "btn_s3_save_bucket"): "creates a billable bucket with no confirm",
    (_STORAGE, "btn_s3_do_upload"): _NO_CONFIRM,
    (_STORAGE, "btn_s3_do_download"): _NO_CONFIRM,
    (_STORAGE, "btn_s3_do_copy"): _NO_CONFIRM,
    (_STORAGE, "btn_s3_do_move"): _NO_CONFIRM,
}
