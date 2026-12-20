"""Pytest & real Django / django-payments SQLite in-memory bootstrap."""

from __future__ import annotations

import django
from django.conf import settings
from django.db import connection
import pytest

if not settings.configured:
    settings.configure(
        DEBUG=False,
        SECRET_KEY="test-secret-key-django-payments-paymos",
        ALLOWED_HOSTS=["testserver", "shop.example.com"],
        USE_TZ=True,
        TIME_ZONE="UTC",
        DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
        DATABASES={
            "default": {
                "ENGINE": "django.db.backends.sqlite3",
                "NAME": ":memory:",
            }
        },
        INSTALLED_APPS=[
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "payments",
            "tests.testapp.apps.TestAppConfig",
        ],
        ROOT_URLCONF="tests.testapp.urls",
        PAYMENT_HOST="shop.example.com",
        PAYMENT_USES_SSL=True,
        PAYMENT_MODEL="testapp.Payment",
        PAYMENT_VARIANTS={
            "paymos": (
                "payments_paymos.PaymosProvider",
                {
                    "api_key": "pk_test_demo",
                    "api_secret": "sk_test_secret",
                    "webhook_secret": "whsec_primary",
                    "secondary_webhook_secret": "whsec_rotated",
                    "project_id": "prj_demo1",
                },
            ),
            "paymos_live": (
                "payments_paymos.PaymosProvider",
                {
                    "api_key": "pk_live_demo",
                    "api_secret": "sk_live_secret",
                    "webhook_secret": "whsec_primary",
                    "project_id": "prj_demo1",
                },
            ),
        },
    )
    django.setup()

from payments.core import PROVIDER_CACHE  # noqa: E402
from tests.testapp.models import Payment  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _create_payment_schema() -> None:
    with connection.schema_editor() as editor:
        editor.create_model(Payment)


@pytest.fixture(autouse=True)
def _clean_db_and_provider_cache():
    PROVIDER_CACHE.clear()
    Payment.objects.all().delete()
    yield
    PROVIDER_CACHE.clear()
    Payment.objects.all().delete()
