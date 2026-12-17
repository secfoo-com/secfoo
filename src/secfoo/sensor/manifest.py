"""Deployment manifest generator for `secfoo sensor manifest` (#71)."""

from __future__ import annotations

import json
import shlex

from secfoo.__about__ import __version__

SUPPORTED_PLATFORMS = ("kubernetes", "ecs", "cloud-run", "compose", "systemd")
RELEASE_TAG = __version__.split(".dev")[0]
# Build from packaging/docker/Dockerfile.sensor and Dockerfile.probe (see docs/RUNTIME.md).
SENSOR_IMAGE = f"YOUR_REGISTRY/secfoo-sensor:{RELEASE_TAG}"
PROBE_IMAGE = f"YOUR_REGISTRY/secfoo-probe:{RELEASE_TAG}"


def _clean_text(value: str, name: str) -> str:
    clean = (value or "").strip()
    if not clean or "\n" in clean or "\r" in clean:
        raise ValueError(f"{name} must be a single non-empty line.")
    return clean


def generate_manifest(
    *,
    platform: str,
    project: str,
    app: str,
    env: str = "prod",
    server: str = "https://app.secfoo.com",
    sensor_image: str = SENSOR_IMAGE,
    probe_image: str = PROBE_IMAGE,
) -> str:
    """Render an explicit opt-in deployment manifest snippet for `platform` (#71)."""
    target = (platform or "").strip().lower()
    if target not in SUPPORTED_PLATFORMS:
        raise ValueError(
            f"Unsupported --platform {platform!r}; choose one of {', '.join(SUPPORTED_PLATFORMS)}."
        )
    proj = _clean_text(project, "project")
    app_name = _clean_text(app, "app")
    env_name = _clean_text(env, "env")
    srv = _clean_text(server, "server")

    if target == "kubernetes":
        return f"""# Add to your Deployment spec.template (#71)
# Label opts in deliberately; remove label or unset SECFOO_SENSOR to disable.
metadata:
  labels:
    secfoo.com/sensor: "enabled"
spec:
  securityContext:
    runAsNonRoot: true
  volumes:
    - name: secfoo-ipc
      emptyDir: {{}}
    - name: secfoo-probes
      emptyDir: {{}}
    - name: secfoo-spool
      emptyDir: {{}}
    - name: secfoo-api-key
      secret:
        secretName: secfoo-runtime-secret
  initContainers:
    - name: secfoo-probe-init
      image: {json.dumps(probe_image)}
      command: ["sh", "-c", "cp -r /opt/secfoo/probe/. /secfoo-probes/"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        runAsNonRoot: true
      volumeMounts:
        - name: secfoo-probes
          mountPath: /secfoo-probes
  containers:
    - name: app
      env:
        - name: SECFOO_SENSOR
          value: "1"
        - name: SECFOO_SENSOR_ADDR
          value: "unix:///var/run/secfoo/sensor.sock"
        - name: SECFOO_WATCHLIST
          value: "/var/run/secfoo/watchlist.json"
        - name: PYTHONPATH
          value: "/secfoo-probes/python"
        - name: NODE_OPTIONS
          value: "--require /secfoo-probes/node/index.js"
        - name: JAVA_TOOL_OPTIONS
          value: "-javaagent:/secfoo-probes/jvm/secfoo-agent.jar"
      volumeMounts:
        - name: secfoo-ipc
          mountPath: /var/run/secfoo
        - name: secfoo-probes
          mountPath: /secfoo-probes
          readOnly: true
    - name: secfoo-sensor
      image: {json.dumps(sensor_image)}
      args: ["run", "--listen", "unix:///var/run/secfoo/sensor.sock", "--watchlist-out", "/var/run/secfoo/watchlist.json", "--spool-dir", "/var/spool/secfoo"]
      env:
        - name: SECFOO_API_KEY_FILE
          value: "/var/run/secrets/secfoo/api-key"
        - name: SECFOO_SERVER
          value: {json.dumps(srv)}
        - name: SECFOO_PROJECT
          value: {json.dumps(proj)}
        - name: SECFOO_APP
          value: {json.dumps(app_name)}
        - name: SECFOO_ENV
          value: {json.dumps(env_name)}
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        runAsNonRoot: true
      volumeMounts:
        - name: secfoo-ipc
          mountPath: /var/run/secfoo
        - name: secfoo-spool
          mountPath: /var/spool/secfoo
        - name: secfoo-api-key
          mountPath: /var/run/secrets/secfoo
          readOnly: true
"""

    if target == "ecs":
        task = {
            "family": f"{app_name}-with-secfoo-sensor",
            "networkMode": "awsvpc",
            "containerDefinitions": [
                {
                    "name": "app",
                    "essential": True,
                    "environment": [
                        {"name": "SECFOO_SENSOR", "value": "1"},
                        {"name": "SECFOO_SENSOR_ADDR", "value": "tcp://127.0.0.1:7461"},
                    ],
                    "dependsOn": [{"containerName": "secfoo-sensor", "condition": "START"}],
                },
                {
                    "name": "secfoo-sensor",
                    "image": sensor_image,
                    "essential": True,
                    "readonlyRootFilesystem": True,
                    "command": ["run", "--listen", "tcp://127.0.0.1:7461"],
                    "environment": [
                        {"name": "SECFOO_SERVER", "value": srv},
                        {"name": "SECFOO_PROJECT", "value": proj},
                        {"name": "SECFOO_APP", "value": app_name},
                        {"name": "SECFOO_ENV", "value": env_name},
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
        return json.dumps(task, indent=2) + "\n"

    if target == "cloud-run":
        return f"""apiVersion: serving.knative.dev/v1
kind: Service
metadata:
  name: {json.dumps(app_name)}
spec:
  template:
    spec:
      containers:
        - name: app
          image: YOUR_APP_IMAGE
          ports:
            - containerPort: 8080
          env:
            - name: SECFOO_SENSOR
              value: "1"
            - name: SECFOO_SENSOR_ADDR
              value: "tcp://127.0.0.1:7461"
        - name: secfoo-sensor
          image: {json.dumps(sensor_image)}
          args: ["run", "--listen", "tcp://127.0.0.1:7461"]
          env:
            - name: SECFOO_SERVER
              value: {json.dumps(srv)}
            - name: SECFOO_PROJECT
              value: {json.dumps(proj)}
            - name: SECFOO_APP
              value: {json.dumps(app_name)}
            - name: SECFOO_ENV
              value: {json.dumps(env_name)}
            - name: SECFOO_API_KEY
              valueFrom:
                secretKeyRef:
                  name: secfoo-api-key
                  key: latest
"""

    if target == "compose":
        return f"""services:
  secfoo-sensor:
    image: {json.dumps(sensor_image)}
    read_only: true
    tmpfs:
      - /tmp
    volumes:
      - secfoo_ipc:/var/run/secfoo
      - secfoo_spool:/var/spool/secfoo
    environment:
      SECFOO_SERVER: {json.dumps(srv)}
      SECFOO_PROJECT: {json.dumps(proj)}
      SECFOO_APP: {json.dumps(app_name)}
      SECFOO_ENV: {json.dumps(env_name)}
      SECFOO_API_KEY_FILE: /run/secrets/secfoo_api_key
    command: ["run", "--listen", "unix:///var/run/secfoo/sensor.sock", "--watchlist-out", "/var/run/secfoo/watchlist.json", "--spool-dir", "/var/spool/secfoo"]
  app:
    depends_on:
      - secfoo-sensor
    volumes:
      - secfoo_ipc:/var/run/secfoo
    environment:
      SECFOO_SENSOR: "1"
      SECFOO_SENSOR_ADDR: unix:///var/run/secfoo/sensor.sock
      SECFOO_WATCHLIST: /var/run/secfoo/watchlist.json

volumes:
  secfoo_ipc:
  secfoo_spool:
"""

    # systemd
    return f"""# /etc/systemd/system/secfoo-sensor.service
[Unit]
Description=Secfoo Runtime Sensor ({app_name})
After=network-online.target

[Service]
Type=simple
User=secfoo
Group=secfoo
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/run/secfoo /var/spool/secfoo
Environment=SECFOO_SERVER={shlex.quote(srv)}
Environment=SECFOO_PROJECT={shlex.quote(proj)}
Environment=SECFOO_APP={shlex.quote(app_name)}
Environment=SECFOO_ENV={shlex.quote(env_name)}
EnvironmentFile=/etc/secfoo/sensor.env
ExecStart=/usr/local/bin/secfoo sensor run --listen unix:///var/run/secfoo/sensor.sock --watchlist-out /var/run/secfoo/watchlist.json --spool-dir /var/spool/secfoo
Restart=always

[Install]
WantedBy=multi-user.target
"""
