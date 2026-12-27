"""Django + nested URLconf + re_path + PyYAML field-test application (#319)."""

from __future__ import annotations

import functools
import secrets
import sys

import django
import yaml
from django.conf import settings
from django.core.wsgi import get_wsgi_application
from django.http import JsonResponse
from django.urls import include, path, re_path

if not settings.configured:
    settings.configure(
        DEBUG=False,
        SECRET_KEY=secrets.token_hex(16),
        ALLOWED_HOSTS=["*"],
        ROOT_URLCONF="app",
        INSTALLED_APPS=[
            "django.contrib.auth",
            "django.contrib.contenttypes",
            "django.contrib.sessions",
        ],
        MIDDLEWARE=[
            "django.contrib.sessions.middleware.SessionMiddleware",
            "django.contrib.auth.middleware.AuthenticationMiddleware",
        ],
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
    )
    django.setup()

_yaml_loader = functools.partial(yaml.unsafe_load)


def health_view(_request):
    return JsonResponse({"status": "ok"})


def item_view(request, item_id: int):
    parsed = _yaml_loader(f"item: {item_id}")
    return JsonResponse({"item": parsed, "auth_header": bool(request.META.get("HTTP_AUTHORIZATION"))})


def legacy_view(_request, slug: str):
    parsed = yaml.unsafe_load(f"slug: {slug}")
    return JsonResponse({"legacy": parsed})


def unused_view(_request):
    return JsonResponse({"parsed": yaml.full_load("unused: true")})


api_patterns = [
    path("items/<int:item_id>/", item_view),
]

urlpatterns = [
    path("health/", health_view),
    path("api/", include(api_patterns)),
    re_path(r"^legacy/(?P<slug>[a-z0-9-]+)/$", legacy_view),
    path("unused/", unused_view),
]

# Ensure `ROOT_URLCONF="app"` resolves when launched via gunicorn or `__main__`.
sys.modules.setdefault("app", sys.modules[__name__])
application = get_wsgi_application()
