"""Price cell formatting for the OVH create wizard."""
import pytest

from servonaut.screens.ovh_cloud_create import _price_label


@pytest.mark.parametrize(
    "price,currency,expected",
    [
        ("25.00 EUR", "EUR", "25.00 EUR"),
        ("25.00 eur", "EUR", "25.00 eur"),
        ("0.0086€", "EUR", "0.0086€"),
        ("12.99", "EUR", "12.99 EUR"),
        ("12.99", "", "12.99"),
        ("", "EUR", "—"),
    ],
)
def test_price_label(price, currency, expected):
    assert _price_label(price, currency) == expected
