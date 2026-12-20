from __future__ import annotations

from collections.abc import Iterable
from decimal import Decimal

from django.db import models
from payments import PurchasedItem
from payments.models import BasePayment


class Payment(BasePayment):
    """Concrete django-payments BasePayment model backed by SQLite for E2E tests."""

    total = models.DecimalField(max_digits=14, decimal_places=6, default=Decimal("0.00"))
    captured_amount = models.DecimalField(max_digits=14, decimal_places=6, default=Decimal("0.00"))

    class Meta:
        app_label = "testapp"

    def __init__(self, *args, **kwargs):
        self._test_items: list[PurchasedItem] = []
        self._custom_success_url: str | None = None
        self._custom_failure_url: str | None = None
        super().__init__(*args, **kwargs)

    def get_failure_url(self) -> str:
        if self._custom_failure_url is not None:
            return self._custom_failure_url
        return f"https://shop.example.com/orders/{self.pk or 0}/failed/"

    def get_success_url(self) -> str:
        if self._custom_success_url is not None:
            return self._custom_success_url
        return f"https://shop.example.com/orders/{self.pk or 0}/success/"

    def get_purchased_items(self) -> Iterable[PurchasedItem]:
        return list(self._test_items)
