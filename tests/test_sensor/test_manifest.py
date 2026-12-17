"""Validation tests for `#71` deployment manifests, containers, examples, and docs/RUNTIME.md."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from secfoo.cli import app
from secfoo.sensor.manifest import SUPPORTED_PLATFORMS, generate_manifest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("platform", SUPPORTED_PLATFORMS)
def test_sensor_manifest_cli_outputs_valid_config(platform):
    res = CliRunner().invoke(
        app,
        [
            "sensor",
            "manifest",
            "--platform",
            platform,
            "--project",
            "https://github.com/acme/payments",
            "--app",
            "payments",
            "--env",
            "prod",
        ],
        env={"NO_COLOR": "1", "TERM": "dumb"},
    )
    assert res.exit_code == 0, res.output
    assert "payments" in res.output
    assert "https://github.com/acme/payments" in res.output
    # Must never embed an actual API key value or :latest image tags
    assert "sfc_live_" not in res.output and "sfc_ingest_" not in res.output
    assert ":latest" not in res.output
    assert "ghcr.io/secfoo-com/secfoo-sensor" not in res.output
    assert "ghcr.io/secfoo-com/secfoo-probe" not in res.output
    if platform == "ecs":
        parsed = json.loads(res.output)
        assert parsed["containerDefinitions"][0]["name"] == "app"
    elif platform in ("kubernetes", "cloud-run", "compose"):
        parsed = yaml.safe_load(res.output)
        assert isinstance(parsed, dict)


@pytest.mark.parametrize("value", ["2024", "on", "1.10", "null", "acme: web", "*prod"])
def test_compose_manifest_keeps_environment_values_as_strings(value):
    rendered = generate_manifest(platform="compose", project=value, app=value, env=value)
    environment = yaml.safe_load(rendered)["services"]["secfoo-sensor"]["environment"]
    for name in ("SECFOO_PROJECT", "SECFOO_APP", "SECFOO_ENV"):
        assert environment[name] == value
    assert environment["SECFOO_SERVER"] == "https://app.secfoo.com"


def test_sensor_manifest_rejects_unknown_platform_and_newlines():
    with pytest.raises(ValueError, match="Unsupported --platform"):
        generate_manifest(platform="nomad", project="p", app="a")
    with pytest.raises(ValueError, match="single non-empty line"):
        generate_manifest(platform="compose", project="p\nevil", app="a")


@pytest.mark.parametrize("value", ["2024", "on", "1.10", "null", "acme: web", "*prod"])
def test_cloud_run_manifest_keeps_name_and_environment_values_as_strings(value):
    rendered = generate_manifest(platform="cloud-run", project=value, app=value, env=value)
    service = yaml.safe_load(rendered)
    assert service["metadata"]["name"] == value
    sensor = service["spec"]["template"]["spec"]["containers"][1]
    environment = {item["name"]: item.get("value") for item in sensor["env"]}
    for name in ("SECFOO_PROJECT", "SECFOO_APP", "SECFOO_ENV"):
        assert environment[name] == value


@pytest.mark.parametrize("platform", ["kubernetes", "cloud-run", "compose"])
@pytest.mark.parametrize("image", ["1.10", "registry.local:5000/sensor:1.0", "*img"])
def test_yaml_manifests_keep_image_values_as_strings(platform, image):
    rendered = generate_manifest(
        platform=platform, project="p", app="a", sensor_image=image, probe_image=image
    )
    parsed = yaml.safe_load(rendered)
    if platform == "kubernetes":
        containers = parsed["spec"]["containers"][1:] + parsed["spec"]["initContainers"]
    elif platform == "cloud-run":
        containers = parsed["spec"]["template"]["spec"]["containers"][1:]
    else:
        containers = [parsed["services"]["secfoo-sensor"]]
    for container in containers:
        assert container["image"] == image


def test_examples_runtime_deliverables_and_dockerfiles_parse_cleanly():
    ex = ROOT / "examples" / "runtime"
    k8s_dep = yaml.safe_load((ex / "kubernetes" / "deployment-sidecar.yaml").read_text(encoding="utf-8"))
    assert k8s_dep["kind"] == "Deployment"
    assert k8s_dep["metadata"]["labels"]["secfoo.com/sensor"] == "enabled"

    kustom = yaml.safe_load((ex / "kubernetes" / "kustomization.yaml").read_text(encoding="utf-8"))
    assert "deployment-sidecar.yaml" in kustom["resources"]

    ecs = json.loads((ex / "ecs" / "task-definition.json").read_text(encoding="utf-8"))
    assert {c["name"] for c in ecs["containerDefinitions"]} == {"app", "secfoo-sensor"}

    cr = yaml.safe_load((ex / "cloud-run" / "service.yaml").read_text(encoding="utf-8"))
    assert cr["kind"] == "Service"

    comp = yaml.safe_load((ex / "compose" / "docker-compose.yml").read_text(encoding="utf-8"))
    assert {"secfoo-serve", "secfoo-sensor", "sample-app"}.issubset(comp["services"].keys())

    assert (ex / "systemd" / "secfoo-sensor.service").is_file()
    assert (ex / "systemd" / "secfoo-sensor.env.example").is_file()
    assert (ex / "windows" / "install-service.ps1").is_file()
    assert (ex / "windows" / "uninstall-service.ps1").is_file()
    assert (ex / "lambda" / "direct-handler.py").is_file()
    assert (ex / "lambda" / "extension.sh").is_file()

    sensor_df = (ROOT / "packaging" / "docker" / "Dockerfile.sensor").read_text(encoding="utf-8")
    probe_df = (ROOT / "packaging" / "docker" / "Dockerfile.probe").read_text(encoding="utf-8")
    assert "USER secfoo" in sensor_df
    assert "@sha256:" in sensor_df and "@sha256:" in probe_df
    assert "/opt/secfoo/probe/python" in probe_df
    assert "/opt/secfoo/probe/node" in probe_df


def test_runtime_docs_cover_required_sections():
    doc = (ROOT / "docs" / "RUNTIME.md").read_text(encoding="utf-8")
    for heading in (
        "Opt-In by Default",
        "Deployment Modes",
        "Environment Variables",
        "Measured Overhead",
        "Privacy Contract",
        "Disable & Uninstall",
    ):
        assert heading in doc
    for env_var in ("SECFOO_SENSOR", "SECFOO_SENSOR_ADDR", "SECFOO_EVENTS_OUT", "SECFOO_WATCHLIST", "SECFOO_API_KEY_FILE"):
        assert env_var in doc


def _secfoo_sensor_invocations(text: str) -> list[tuple[str, list[str]]]:
    import re

    found = []
    for match in re.finditer(r"secfoo sensor ([a-z-]+)((?:\s+--[a-z-]+(?:[ =][^\s`\"\\]+)?)*)", text):
        flags = re.findall(r"--[a-z-]+", match.group(2))
        found.append((match.group(1), flags))
    return found


def test_every_secfoo_sensor_command_in_examples_and_generated_manifests_exists():
    # Shipped examples must only call `secfoo sensor` subcommands and flags the
    # CLI actually has (an earlier version called `install --platform` and
    # `uninstall`, which don't exist).
    from typer.main import get_command

    sensor = get_command(app).commands["sensor"]
    texts = [p.read_text(encoding="utf-8") for p in (ROOT / "examples" / "runtime").rglob("*") if p.is_file()]
    texts.append((ROOT / "docs" / "RUNTIME.md").read_text(encoding="utf-8"))
    texts.extend(generate_manifest(platform=p, project="acme/web", app="web", env="prod") for p in SUPPORTED_PLATFORMS)

    invocations = [inv for text in texts for inv in _secfoo_sensor_invocations(text)]
    assert invocations, "expected the examples to invoke `secfoo sensor`"
    for sub, flags in invocations:
        assert sub in sensor.commands, f"`secfoo sensor {sub}` does not exist"
        known = {opt for param in sensor.commands[sub].params for opt in param.opts}
        for flag in flags:
            assert flag in known, f"`secfoo sensor {sub}` has no {flag} option"
