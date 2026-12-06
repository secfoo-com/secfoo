"""Deployment manifest generator for `secfoo sensor manifest` (#71).

Generates opt-in, least-privilege sidecar and host-daemon snippets for
Kubernetes, AWS ECS/Fargate, Google Cloud Run, Docker Compose, and systemd
without hardcoding secrets or mutating cluster state.
"""

from __future__ import annotations

import json
import re
from typing import Literal

Platform = Literal["kubernetes", "ecs", "cloud-run", "compose", "systemd"]
SUPPORTED_PLATFORMS: tuple[Platform, ...] = (
    "kubernetes",
    "ecs",
    "cloud-run",
    "compose",
    "systemd",
)

DEFAULT_SENSOR_IMAGE = "ghcr.io/secfoo-com/secfoo:latest"
DEFAULT_PROBE_IMAGE = "ghcr.io/secfoo-com/secfoo-probe:latest"
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")


def _validate_identifier(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned or not _SAFE_IDENT_RE.match(cleaned):
        raise ValueError(
            f"Invalid {field_name} {value!r}: must be 1-128 characters of [A-Za-z0-9._:/-]."
        )
    return cleaned


def _kubernetes_manifest(project: str, app: str, env: str, sensor_image: str, probe_image: str) -> str:
    return f"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: {app}
  labels:
    secfoo.com/sensor: enabled
spec:
  template:
    metadata:
      labels:
        secfoo.com/sensor: enabled
    spec:
      volumes:
        - name: secfoo-sock
          emptyDir: {{}}
        - name: secfoo-probe
          emptyDir: {{}}
      initContainers:
        - name: secfoo-probe-init
          image: {probe_image}
          command: ["sh", "-c", "cp -R /opt/secfoo/probe/. /secfoo-probe/"]
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: secfoo-probe
              mountPath: /secfoo-probe
      containers:
        - name: {app}
          env:
            - name: SECFOO_SENSOR
              value: "1"
            - name: SECFOO_SENSOR_ADDR
              value: "unix:///var/run/secfoo/sensor.sock"
            - name: SECFOO_PROJECT
              value: "{project}"
            - name: SECFOO_APP
              value: "{app}"
            - name: SECFOO_ENV
              value: "{env}"
          volumeMounts:
            - name: secfoo-sock
              mountPath: /var/run/secfoo
            - name: secfoo-probe
              mountPath: /opt/secfoo/probe
              readOnly: true
        - name: secfoo-sensor
          image: {sensor_image}
          args:
            - "sensor"
            - "run"
            - "--listen"
            - "unix:///var/run/secfoo/sensor.sock"
          env:
            - name: SECFOO_PROJECT
              value: "{project}"
            - name: SECFOO_APP
              value: "{app}"
            - name: SECFOO_ENV
              value: "{env}"
            - name: SECFOO_API_KEY
              valueFrom:
                secretKeyRef:
                  name: secfoo-credentials
                  key: api-key
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: secfoo-sock
              mountPath: /var/run/secfoo
"""


def _ecs_manifest(project: str, app: str, env: str, sensor_image: str) -> str:
    payload = {
        "family": f"{app}-with-secfoo-sensor",
        "networkMode": "awsvpc",
        "requiresCompatibilities": ["FARGATE"],
        "cpu": "512",
        "memory": "1024",
        "containerDefinitions": [
            {
                "name": app,
                "image": f"your-registry/{app}:latest",
                "essential": True,
                "environment": [
                    {"name": "SECFOO_SENSOR", "value": "1"},
                    {"name": "SECFOO_SENSOR_ADDR", "value": "tcp://127.0.0.1:7461"},
                    {"name": "SECFOO_PROJECT", "value": project},
                    {"name": "SECFOO_APP", "value": app},
                    {"name": "SECFOO_ENV", "value": env},
                ],
                "dependsOn": [{"containerName": "secfoo-sensor", "condition": "START"}],
            },
            {
                "name": "secfoo-sensor",
                "image": sensor_image,
                "essential": False,
                "readonlyRootFilesystem": True,
                "command": ["secfoo", "sensor", "run", "--listen", "tcp://127.0.0.1:7461"],
                "environment": [
                    {"name": "SECFOO_PROJECT", "value": project},
                    {"name": "SECFOO_APP", "value": app},
                    {"name": "SECFOO_ENV", "value": env},
                ],
                "secrets": [
                    {
                        "name": "SECFOO_API_KEY",
                        "valueFrom": "arn:aws:secretsmanager:REGION:ACCOUNT:secret:secfoo/api-key",
                    }
                ],
            },
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def _cloud_run_manifest(project: str, app: str, env: str, sensor_image: str) -> str:
    return f"""apiVersion: serving.knative.dev/v1
kind: Service
metadata:
  name: {app}
  labels:
    secfoo.com/sensor: enabled
spec:
  template:
    spec:
      volumes:
        - name: secfoo-sock
          emptyDir:
            medium: Memory
      containers:
        - name: {app}
          image: REGION-docker.pkg.dev/PROJECT/REPO/{app}:latest
          ports:
            - containerPort: 8080
          env:
            - name: SECFOO_SENSOR
              value: "1"
            - name: SECFOO_SENSOR_ADDR
              value: "unix:///var/run/secfoo/sensor.sock"
            - name: SECFOO_PROJECT
              value: "{project}"
            - name: SECFOO_APP
              value: "{app}"
            - name: SECFOO_ENV
              value: "{env}"
          volumeMounts:
            - name: secfoo-sock
              mountPath: /var/run/secfoo
        - name: secfoo-sensor
          image: {sensor_image}
          args:
            - "sensor"
            - "run"
            - "--listen"
            - "unix:///var/run/secfoo/sensor.sock"
          env:
            - name: SECFOO_PROJECT
              value: "{project}"
            - name: SECFOO_APP
              value: "{app}"
            - name: SECFOO_ENV
              value: "{env}"
            - name: SECFOO_API_KEY
              valueFrom:
                secretKeyRef:
                  name: secfoo-api-key
                  key: latest
          volumeMounts:
            - name: secfoo-sock
              mountPath: /var/run/secfoo
"""


def _compose_manifest(project: str, app: str, env: str, sensor_image: str) -> str:
    return f"""services:
  secfoo-sensor:
    image: {sensor_image}
    command: ["secfoo", "sensor", "run", "--listen", "unix:///var/run/secfoo/sensor.sock"]
    read_only: true
    environment:
      SECFOO_PROJECT: "{project}"
      SECFOO_APP: "{app}"
      SECFOO_ENV: "{env}"
      SECFOO_API_KEY: "${{SECFOO_API_KEY}}"
    volumes:
      - secfoo-sock:/var/run/secfoo

  {app}:
    build: .
    depends_on:
      - secfoo-sensor
    environment:
      SECFOO_SENSOR: "1"
      SECFOO_SENSOR_ADDR: "unix:///var/run/secfoo/sensor.sock"
      SECFOO_PROJECT: "{project}"
      SECFOO_APP: "{app}"
      SECFOO_ENV: "{env}"
    volumes:
      - secfoo-sock:/var/run/secfoo

volumes:
  secfoo-sock:
"""


def _systemd_manifest(project: str, app: str, env: str) -> str:
    return f"""[Unit]
Description=Secfoo Runtime Sensor ({app})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=secfoo
Group=secfoo
RuntimeDirectory=secfoo
RuntimeDirectoryMode=0750
Environment=SECFOO_PROJECT={project}
Environment=SECFOO_APP={app}
Environment=SECFOO_ENV={env}
EnvironmentFile=/etc/secfoo/sensor.env
ExecStart=/usr/local/bin/secfoo sensor run --listen unix:///run/secfoo/sensor.sock
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
"""


def generate_manifest(
    platform: str,
    *,
    project: str,
    app: str,
    env: str = "production",
    sensor_image: str = DEFAULT_SENSOR_IMAGE,
    probe_image: str = DEFAULT_PROBE_IMAGE,
) -> str:
    """Generate a reviewable deployment snippet for `platform` (#71)."""
    normalized = platform.strip().lower()
    if normalized not in SUPPORTED_PLATFORMS:
        supported = ", ".join(SUPPORTED_PLATFORMS)
        raise ValueError(f"Unsupported platform {platform!r}; expected one of: {supported}.")

    safe_project = _validate_identifier(project, "project")
    safe_app = _validate_identifier(app, "app")
    safe_env = _validate_identifier(env, "env")

    if normalized == "kubernetes":
        return _kubernetes_manifest(safe_project, safe_app, safe_env, sensor_image, probe_image)
    if normalized == "ecs":
        return _ecs_manifest(safe_project, safe_app, safe_env, sensor_image)
    if normalized == "cloud-run":
        return _cloud_run_manifest(safe_project, safe_app, safe_env, sensor_image)
    if normalized == "compose":
        return _compose_manifest(safe_project, safe_app, safe_env, sensor_image)
    return _systemd_manifest(safe_project, safe_app, safe_env)
