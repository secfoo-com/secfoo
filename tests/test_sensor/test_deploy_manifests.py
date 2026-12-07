"""Tests for #71 runtime sensor deployment manifests, examples, Dockerfiles, and CLI."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from secfoo.cli import app
from secfoo.runtime.deploy_manifests import SUPPORTED_PLATFORMS, generate_manifest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("platform", SUPPORTED_PLATFORMS)
def test_generate_manifest_all_platforms_valid(platform: str):
    out = generate_manifest(platform, project="acme/billing", app="billing-api", env="staging")
    assert "billing-api" in out
    assert "acme/billing" in out
    if platform == "ecs":
        data = json.loads(out)
        assert data["family"] == "billing-api-with-secfoo-sensor"
        assert len(data["containerDefinitions"]) == 2
        assert data["containerDefinitions"][1]["readonlyRootFilesystem"] is True
        assert data["containerDefinitions"][1]["secrets"][0]["name"] == "SECFOO_API_KEY"
    elif platform in ("kubernetes", "cloud-run", "compose"):
        data = yaml.safe_load(out)
        assert isinstance(data, dict)
        if platform == "kubernetes":
            assert data["metadata"]["labels"]["secfoo.com/sensor"] == "enabled"
            containers = data["spec"]["template"]["spec"]["containers"]
            assert containers[1]["securityContext"]["readOnlyRootFilesystem"] is True
            assert containers[1]["securityContext"]["runAsNonRoot"] is True
    else:
        assert "[Service]" in out
        assert "User=secfoo" in out
        assert "ProtectSystem=strict" in out


def test_generate_manifest_rejects_invalid_platform_and_identifiers():
    with pytest.raises(ValueError, match="Unsupported platform"):
        generate_manifest("heroku", project="acme/app", app="app")
    with pytest.raises(ValueError, match="Invalid project"):
        generate_manifest("compose", project="bad project\n", app="app")


def test_cli_sensor_manifest_command():
    runner = CliRunner()
    ok = runner.invoke(
        app,
        ["sensor", "manifest", "--platform", "kubernetes", "--project", "acme/web", "--app", "web", "--env", "prod"],
    )
    assert ok.exit_code == 0, ok.output
    parsed = yaml.safe_load(ok.stdout)
    assert parsed["kind"] == "Deployment"
    assert parsed["metadata"]["name"] == "web"

    bad = runner.invoke(
        app,
        ["sensor", "manifest", "--platform", "unknown", "--project", "acme/web", "--app", "web"],
    )
    assert bad.exit_code == 2


def test_examples_and_dockerfiles_present_and_valid():
    yaml_files = [
        ROOT / "examples" / "runtime" / "kubernetes" / "deployment-patch.yaml",
        ROOT / "examples" / "runtime" / "kubernetes" / "kustomization.yaml",
        ROOT / "examples" / "runtime" / "cloud-run" / "service.yaml",
        ROOT / "examples" / "runtime" / "compose" / "docker-compose.yml",
    ]
    for path in yaml_files:
        assert path.is_file(), f"Missing {path}"
        assert isinstance(yaml.safe_load(path.read_text(encoding="utf-8")), dict)

    ecs_path = ROOT / "examples" / "runtime" / "ecs" / "task-definition.json"
    assert isinstance(json.loads(ecs_path.read_text(encoding="utf-8")), dict)

    for rel in (
        "examples/runtime/systemd/secfoo-sensor.service",
        "examples/runtime/windows/install-service.ps1",
        "examples/runtime/windows/uninstall-service.ps1",
        "examples/runtime/lambda/extension.sh",
        "examples/runtime/lambda/README.md",
        "docs/RUNTIME.md",
    ):
        assert (ROOT / rel).is_file(), f"Missing {rel}"

    sensor_df = (ROOT / "deploy" / "docker" / "Dockerfile.sensor").read_text(encoding="utf-8")
    probe_df = (ROOT / "deploy" / "docker" / "Dockerfile.probe").read_text(encoding="utf-8")
    assert "USER secfoo" in sensor_df
    assert "USER secfoo" in probe_df
    assert "/opt/secfoo/probe/python" in probe_df
    assert "/opt/secfoo/probe/jvm/secfoo-agent.jar" in probe_df
    assert "/opt/secfoo/probe/dotnet/" in probe_df
    assert '"sensor", "run"' in sensor_df


def test_generated_sensor_commands_match_real_cli():
    runner = CliRunner()
    help_res = runner.invoke(
        app,
        ["sensor", "run", "--help"],
        env={"NO_COLOR": "1", "TERM": "dumb"},
    )
    assert help_res.exit_code == 0, help_res.output
    plain_help = re.sub(r"\x1b\[[0-9;]*m", "", help_res.output)
    assert "--listen" in plain_help

    # Verify every generated manifest and example invokes `sensor run` (not `sensor serve`)
    for platform in SUPPORTED_PLATFORMS:
        out = generate_manifest(platform, project="acme/app", app="app", env="prod")
        assert "sensor serve" not in out
        assert "--listen" in out
        assert ('"sensor"' in out and '"run"' in out) or "sensor run" in out

    for rel in (
        "deploy/docker/Dockerfile.sensor",
        "examples/runtime/systemd/secfoo-sensor.service",
        "examples/runtime/lambda/extension.sh",
        "examples/runtime/windows/install-service.ps1",
        "examples/runtime/compose/docker-compose.yml",
        "examples/runtime/ecs/task-definition.json",
        "examples/runtime/kubernetes/deployment-patch.yaml",
        "examples/runtime/cloud-run/service.yaml",
    ):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "sensor serve" not in text, f"Stale 'sensor serve' in {rel}"
        assert "run" in text and "--listen" in text, f"Missing 'sensor run --listen' in {rel}"
