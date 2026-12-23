from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import socket
import subprocess
import textwrap
from pathlib import Path

import pytest

BASH = shutil.which("bash")
if BASH is None:
    raise FileNotFoundError("bash is required for test_live_validation_contract tests")
BASH = str(Path(BASH).absolute())
NODE = shutil.which("node")
if NODE is None:
    raise FileNotFoundError("node is required for test_live_validation_contract tests")
NODE = str(Path(NODE).absolute())

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "validate-live.sh"
NATIVE_HISTORY_EVALUATOR = ROOT / "scripts" / "lib" / "evaluate-native-tool-history.mjs"
DIGEST = "a" * 64
ECR_REGISTRY = "123456789012.dkr.ecr.us-west-2.amazonaws.com"
RUNTIME_IMAGE = f"{ECR_REGISTRY}/openclaw-enterprise/runtime@sha256:{DIGEST}"
AGENTGATEWAY_DIGEST = "b" * 64
AGENTGATEWAY_IMAGE = (
    f"{ECR_REGISTRY}/openclaw-enterprise/agentgateway@sha256:{AGENTGATEWAY_DIGEST}"
)
OCE_API_DIGEST = "c" * 64
OCE_API_IMAGE = f"{ECR_REGISTRY}/openclaw-enterprise/api@sha256:{OCE_API_DIGEST}"
OCE_SOURCE_REVISION = "86c8c12310f691bb21651118ffffd6bfd460e9ff"  # pragma: allowlist secret -- public source revision
GIT_REVISION = "d" * 40


FAKE_COMMAND = textwrap.dedent(
    f"""\
    #!/usr/bin/env python3
    import base64
    import http.server
    import json
    import os
    import re
    import signal
    import sys
    from pathlib import Path

    tool = Path(sys.argv[0]).name
    args = sys.argv[1:]
    state_dir = Path(os.environ["FAKE_STATE_DIR"])
    scenario = os.environ.get("FAKE_SCENARIO", "pass")
    log_path = state_dir / "commands.jsonl"
    with log_path.open("a") as log:
        log.write(json.dumps({{"tool": tool, "args": args}}) + "\\n")

    digest = "{DIGEST}"
    image = "{RUNTIME_IMAGE}"

    def emit(value):
        if isinstance(value, (dict, list)):
            print(json.dumps(value))
        else:
            print(value)

    def pod(
        namespace, name, uid, app_name, oce_namespace, agent_id, replica_set,
        revision, pvc_name,
    ):
        return {{
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {{
                "name": name,
                "namespace": namespace,
                "uid": uid,
                "labels": {{
                    "app.kubernetes.io/managed-by": "openclaw-enterprise",
                    "app.kubernetes.io/name": app_name,
                    "openclaw.dev/workload-role": "gateway",
                    "openclaw.dev/namespace": oce_namespace,
                    "openclaw.dev/agent": agent_id,
                    "openclaw.dev/revision": revision,
                }},
                "annotations": {{}},
                "ownerReferences": [{{
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "name": replica_set,
                    "uid": "rs-uid-" + uid,
                    "controller": True,
                }}],
            }},
            "spec": {{
                "runtimeClassName": "isolated-sandbox",
                "automountServiceAccountToken": False,
                "serviceAccountName": "agent-" + namespace,
                "containers": [{{
                    "name": "gateway",
                    "image": image,
                    "ports": [{{"name": "http", "containerPort": 8080}}],
                    "securityContext": {{
                        "allowPrivilegeEscalation": False,
                        "privileged": False,
                        "readOnlyRootFilesystem": True,
                        "runAsNonRoot": True,
                        "runAsUser": 1000,
                        "runAsGroup": 1000,
                        "seccompProfile": {{"type": "RuntimeDefault"}},
                        "capabilities": {{"drop": ["ALL"]}},
                    }},
                    "env": [
                        {{"name": "OPENCLAW_POD_UID", "valueFrom": {{
                            "fieldRef": {{
                                "apiVersion": "v1",
                                "fieldPath": "metadata.uid",
                            }}
                        }}}},
                        {{"name": "OPENAI_API_KEY", "valueFrom": {{
                            "secretKeyRef": {{"name": "gateway-key", "key": "key"}}
                        }}}},
                        {{"name": "OPENCLAW_GATEWAY_PASSWORD", "valueFrom": {{
                            "secretKeyRef": {{"name": "gateway-password", "key": "gateway-password"}}
                        }}}},
                    ],
                    "volumeMounts": [
                        {{
                            "name": "runtime-state",
                            "mountPath": "/home/node",
                        }},
                        {{
                            "name": "runtime-state",
                            "mountPath": (
                                "/home/node/.openclaw/agents/main/agent/codex-home"
                            ),
                            "subPath": "gateway-codex-home",
                        }},
                        {{
                            "name": "openclaw-gateway-state",
                            "mountPath": "/home/node/.openclaw",
                        }},
                        {{
                            "name": "openclaw-configuration",
                            "mountPath": "/etc/openclaw",
                            "readOnly": True,
                        }},
                        {{
                            "name": "agentgateway-ca",
                            "mountPath": "/etc/agentgateway-ca",
                            "readOnly": True,
                        }},
                        {{
                            "name": "openclaw-service-principal",
                            "mountPath": "/var/run/secrets/openclaw/service-principal",
                            "readOnly": True,
                        }},
                    ],
                }}],
                "initContainers": [{{
                    "name": "prepare-private-state",
                    "image": image,
                    "volumeMounts": [
                        {{
                            "name": "runtime-state",
                            "mountPath": "/runtime-state",
                        }},
                        {{
                            "name": "openclaw-gateway-state",
                            "mountPath": "/gateway-state",
                        }},
                    ],
                }}],
                "volumes": [
                    {{
                        "name": "runtime-state",
                        "emptyDir": {{}},
                    }},
                    {{
                        "name": "openclaw-service-principal",
                        "projected": {{"sources": [{{
                            "serviceAccountToken": {{
                                "audience": "openclaw-enterprise",
                                "expirationSeconds": 900,
                                "path": "token",
                            }}
                        }}]}},
                    }},
                    {{
                        "name": "openclaw-gateway-state",
                        "persistentVolumeClaim": {{"claimName": pvc_name}},
                    }},
                    {{
                        "name": "openclaw-configuration",
                        "configMap": {{
                            "name": "gateway-aaaaaaaaaaaa-rev-012345abcdef",
                            "items": [{{"key": "openclaw.json", "path": "openclaw.json"}}],
                        }},
                    }},
                    {{
                        "name": "agentgateway-ca",
                        "configMap": {{
                            "name": "agentgateway-ca",
                            "items": [{{"key": "ca.crt", "path": "ca.crt"}}],
                        }},
                    }},
                ],
            }},
            "status": {{
                "phase": "Running",
                "podIP": {{
                    "uid-a-old": "10.0.1.11",
                    "uid-a-new": "10.0.1.12",
                    "uid-b": "10.0.1.21",
                }}.get(uid, "10.0.1.99"),
                "initContainerStatuses": [{{
                    "name": "prepare-private-state",
                    "ready": True,
                    "state": {{"terminated": {{"exitCode": 0}}}},
                    "imageID": "containerd://sha256:" + digest,
                }}],
                "containerStatuses": [{{
                    "name": "gateway",
                    "ready": True,
                    "state": {{"running": {{"startedAt": "2026-01-01T00:00:00Z"}}}},
                    "imageID": "containerd://sha256:" + digest,
                }}],
            }},
        }}

    pod_a = pod(
        "tenant-a-k8s", "tenant-a-pod", "uid-a-old", "gateway-aaaaaaaaaaaa",
        "ns_aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "agt_aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "rs-a",
        "rev_aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "pvc-a",
    )
    pod_a_new = pod(
        "tenant-a-k8s", "tenant-a-replacement", "uid-a-new", "gateway-aaaaaaaaaaaa",
        "ns_aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "agt_aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "rs-a",
        "rev_aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "pvc-a",
    )
    pod_a_new["spec"]["containers"][0]["ports"][0]["containerPort"] = 9090
    if scenario == "replacement_wrong_revision":
        pod_a_new["metadata"]["labels"]["openclaw.dev/revision"] = (
            "rev_cccccccc-cccc-4ccc-8ccc-cccccccccccc"
        )
    pod_b = pod(
        "tenant-b-k8s", "tenant-b-pod", "uid-b", "gateway-bbbbbbbbbbbb",
        "ns_bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "agt_bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "rs-b",
        "rev_bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "pvc-b",
    )
    if scenario == "missing_pod_uid_downward_api":
        pod_a["spec"]["containers"][0]["env"] = [
            item
            for item in pod_a["spec"]["containers"][0]["env"]
            if item["name"] != "OPENCLAW_POD_UID"
        ]

    if scenario == "sidecar_aws_environment":
        pod_a["spec"]["containers"].append({{
            "name": "credential-sidecar",
            "image": image,
            "env": [{{"name": "AWS_ACCESS_KEY_ID", "value": "not-a-real-key"}}],
        }})
    elif scenario == "init_aws_environment":
        pod_a["spec"]["initContainers"].append({{
            "name": "credential-init",
            "image": image,
            "env": [{{
                "name": "AWS_WEB_IDENTITY_TOKEN_FILE",
                "value": "/var/run/unapproved/token",
            }}],
        }})
    elif scenario == "ephemeral_aws_environment":
        pod_a["spec"]["ephemeralContainers"] = [{{
            "name": "credential-debugger",
            "image": image,
            "env": [{{
                "name": "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                "value": "http://127.0.0.1/credentials",
            }}],
        }}]
    elif scenario == "secret_aws_mount":
        pod_a["spec"]["volumes"].append({{
            "name": "aws-credentials",
            "secret": {{"secretName": "aws-credentials"}},  # pragma: allowlist secret -- Kubernetes Secret fixture
        }})
        pod_a["spec"]["containers"].append({{
            "name": "credential-sidecar",
            "image": image,
            "volumeMounts": [{{
                "name": "aws-credentials",
                "mountPath": "/home/node/.aws",
                "readOnly": True,
            }}],
        }})
    elif scenario == "sidecar_state_pvc_mount":
        pod_a["spec"]["containers"].append({{
            "name": "state-sidecar",
            "image": image,
            "volumeMounts": [{{
                "name": "openclaw-gateway-state",
                "mountPath": "/home/node/.openclaw",
            }}],
        }})
    elif scenario == "wrong_codex_home_subpath":
        pod_a["spec"]["containers"][0]["volumeMounts"][1]["subPath"] = (
            "unexpected-codex-home"
        )
    elif scenario == "csi_credential_mount":
        pod_a["spec"]["volumes"].append({{
            "name": "credential-csi",
            "csi": {{"driver": "secrets-store.csi.k8s.io"}},
        }})
        pod_a["spec"]["containers"][0]["volumeMounts"].append({{
            "name": "credential-csi",
            "mountPath": "/mnt/identity",
            "readOnly": True,
        }})
    elif scenario == "pvc_credential_mount":
        pod_a["spec"]["volumes"].append({{
            "name": "credential-pvc",
            "persistentVolumeClaim": {{"claimName": "credential-pvc"}},
        }})
        pod_a["spec"]["containers"][0]["volumeMounts"].append({{
            "name": "credential-pvc",
            "mountPath": "/mnt/identity",
        }})
    elif scenario == "hostpath_credential_mount":
        pod_a["spec"]["volumes"].append({{
            "name": "host-credentials",
            "hostPath": {{"path": "/root/.aws", "type": "Directory"}},
        }})
        pod_a["spec"]["containers"][0]["volumeMounts"].append({{
            "name": "host-credentials",
            "mountPath": "/mnt/identity",
            "readOnly": True,
        }})

    def cross_probe(name, include_uid=True):
        phase = "Running" if scenario == "cross_tenant_pvc_mounted" else "Pending"
        statuses = [{{
            "name": "cross-tenant-pvc",
            "ready": True,
            "state": {{"running": {{}}}},
        }}] if phase == "Running" else []
        metadata = {{
            "name": name,
            "namespace": "tenant-a-k8s",
            "labels": {{"openclaw.dev/validation": "cross-tenant-pvc"}},
        }}
        if include_uid:
            metadata["uid"] = "uid-cross-pvc"
        return {{
            "metadata": metadata,
            "spec": {{
                "containers": [{{
                    "name": "cross-tenant-pvc",
                    "image": image,
                    "command": ["sh", "-c", "sleep 3600"],
                    "volumeMounts": [{{
                        "name": "cross-tenant-pvc",
                        "mountPath": "/cross-tenant",
                    }}],
                }}],
                "volumes": [{{
                    "name": "cross-tenant-pvc",
                    "persistentVolumeClaim": {{"claimName": "pvc-b"}},
                }}],
                "automountServiceAccountToken": False,
                "enableServiceLinks": False,
                "restartPolicy": "Never",
            }},
            "status": {{
                "phase": phase,
                "containerStatuses": statuses,
            }},
        }}

    def ordinary_control(name, include_uid=True):
        metadata = {{
            "name": name,
            "namespace": "openclaw-enterprise-agw",
            "labels": {{
                "app.kubernetes.io/managed-by":
                    "openclaw-enterprise-blueprint",
                "openclaw.dev/validation": "ordinary-pod-control",
            }},
        }}
        if include_uid:
            metadata["uid"] = "uid-ordinary-control"
        control = {{
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": metadata,
            "spec": {{
                "automountServiceAccountToken": False,
                "enableServiceLinks": False,
                "restartPolicy": "Never",
                "serviceAccountName": "default",
                "containers": [{{
                    "name": "ordinary-control",
                    "image": image,
                    "command": ["sh", "-c", "sleep 3600"],
                    "env": [{{
                        "name": "OPENCLAW_POD_UID",
                        "valueFrom": {{"fieldRef": {{
                            "apiVersion": "v1",
                            "fieldPath": "metadata.uid",
                        }}}},
                    }}],
                    "securityContext": {{
                        "allowPrivilegeEscalation": False,
                        "privileged": False,
                        "readOnlyRootFilesystem": True,
                        "runAsNonRoot": True,
                        "runAsUser": 1000,
                        "runAsGroup": 1000,
                        "seccompProfile": {{"type": "RuntimeDefault"}},
                        "capabilities": {{"drop": ["ALL"]}},
                    }},
                }}],
            }},
            "status": {{
                "phase": "Running",
                "conditions": [{{
                    "type": "Ready",
                    "status": "True",
                }}],
                "containerStatuses": [{{
                    "name": "ordinary-control",
                    "ready": True,
                    "state": {{"running": {{}}}},
                }}],
            }},
        }}
        if scenario == "ordinary_sandboxed_control":
            control["spec"]["runtimeClassName"] = "isolated-sandbox"
        elif scenario == "ordinary_control_has_volume":
            control["spec"]["volumes"] = [{{
                "name": "unexpected",
                "emptyDir": {{}},
            }}]
        elif scenario == "ordinary_not_ready":
            control["status"] = {{
                "phase": "Pending",
                "containerStatuses": [],
            }}
        return control

    def pvc(namespace, name, uid, pv_name):
        return {{
            "metadata": {{"namespace": namespace, "name": name, "uid": uid}},
            "spec": {{"storageClassName": "gp3-oce", "volumeName": pv_name}},
            "status": {{"phase": "Bound"}},
        }}

    def pv(name, uid, namespace, pvc_name, pvc_uid, volume_handle):
        return {{
            "metadata": {{"name": name, "uid": uid}},
            "spec": {{
                "storageClassName": "gp3-oce",
                "claimRef": {{
                    "namespace": namespace,
                    "name": pvc_name,
                    "uid": pvc_uid,
                }},
                "csi": {{
                    "driver": "ebs.csi.aws.com",
                    "volumeHandle": volume_handle,
                }},
            }},
        }}

    pvc_a = pvc("tenant-a-k8s", "pvc-a", "pvc-uid-a", "pv-a")
    pvc_b = pvc("tenant-b-k8s", "pvc-b", "pvc-uid-b", "pv-b")
    pv_a = pv(
        "pv-a", "pv-uid-a", "tenant-a-k8s", "pvc-a", "pvc-uid-a",
        "vol-tenant-a-secret",
    )
    pv_b = pv(
        "pv-b", "pv-uid-b", "tenant-b-k8s", "pvc-b", "pvc-uid-b",
        "vol-tenant-b-secret",
    )

    if tool == "aws":
        if args == ["--version"]:
            emit("aws-cli/2.31.0 Python/3.13.7 Darwin/25.1.0 source/arm64")
        elif args[:2] == ["sts", "get-caller-identity"]:
            emit({{"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/fake"}})
        elif args[:2] == ["eks", "describe-cluster"]:
            emit({{"cluster": {{
                "name": "explicit-cluster",
                "status": "ACTIVE",
                "arn": (
                    "arn:aws:eks:us-west-2:123456789012:cluster/wrong-cluster"
                    if scenario == "wrong_cluster_arn"
                    else "arn:aws:eks:us-west-2:123456789012:cluster/explicit-cluster"
                ),
                "endpoint": "https://eks.example.invalid",
            }}}})
        elif args[:2] == ["eks", "list-pod-identity-associations"]:
            emit({{"associations": []}})
        elif args[:2] == ["ecr", "batch-get-image"]:
            repository = args[args.index("--repository-name") + 1]
            requested_digest = args[args.index("--image-ids") + 1].split("=", 1)[1]
            emit({{
                "images": [{{
                    "registryId": "123456789012",
                    "repositoryName": repository,
                    "imageId": {{"imageDigest": requested_digest}},
                    "imageManifest": json.dumps({{
                        "schemaVersion": 2,
                        "config": {{
                            "mediaType": "application/vnd.oci.image.config.v1+json",
                            "digest": "sha256:" + ("f" * 64),
                            "size": 123,
                        }},
                        "layers": [],
                    }}),
                }}],
                "failures": [],
            }})
        elif args[:2] == ["ecr", "get-download-url-for-layer"]:
            emit("https://ecr.example.invalid/config")
        elif args[:2] == ["kms", "get-public-key"]:
            emit({{
                "KeyId": "arn:aws:kms:us-west-2:123456789012:key/fake-evidence-key",
                "KeyUsage": "SIGN_VERIFY",
                "SigningAlgorithms": ["RSASSA_PSS_SHA_256"],
            }})
        elif args[:2] == ["kms", "sign"]:
            if scenario == "evidence_directory_replaced":
                evidence_dir = state_dir.parent / "evidence"
                displaced_dir = state_dir.parent / "evidence-displaced"
                evidence_dir.rename(displaced_dir)
                evidence_dir.mkdir(mode=0o700)
                (evidence_dir / "replacement-sentinel").write_text("untrusted")
            emit({{
                "KeyId": "arn:aws:kms:us-west-2:123456789012:key/fake-evidence-key",
                "Signature": base64.b64encode(b"fake-kms-signature").decode(),
            }})
        elif args[:2] == ["kms", "verify"]:
            emit({{
                "KeyId": "arn:aws:kms:us-west-2:123456789012:key/fake-evidence-key",
                "SignatureValid": scenario != "kms_verify_failure",
            }})
        else:
            print("unsupported fake aws command", args, file=sys.stderr)
            sys.exit(90)
        sys.exit(0)

    if tool != "kubectl":
        sys.exit(92)

    if args[:1] != ["--context"] or args[1] != "explicit-context":
        print("missing explicit context", file=sys.stderr)
        sys.exit(93)
    args = args[2:]

    if args == ["version", "--client", "-o", "json"]:
        emit({{"clientVersion": {{
            "gitVersion": "v1.34.0",
            "platform": "darwin/arm64",
        }}}})
        sys.exit(0)
    if args[:2] == ["config", "get-contexts"]:
        emit("explicit-context")
        sys.exit(0)
    if args[:2] == ["config", "view"]:
        emit({{"clusters": [{{"cluster": {{"server": "https://eks.example.invalid"}}}}]}})
        sys.exit(0)
    if args == ["get", "--raw=/readyz"]:
        emit("ok")
        sys.exit(0)
    namespace = None
    if args[:1] in (["-n"], ["--namespace"]):
        namespace = args[1]
        args = args[2:]
    args = [
        value
        for value in args
        if not value.startswith("--request-timeout=")
    ]

    if args[:2] == ["get", "persistentvolumeclaim"]:
        name = args[2]
        if namespace == "tenant-a-k8s" and name == "pvc-a":
            emit(pvc_a)
            sys.exit(0)
        if namespace == "tenant-b-k8s" and name == "pvc-b":
            emit(pvc_b)
            sys.exit(0)
        print(
            f'Error from server (NotFound): persistentvolumeclaims "{{name}}" not found',
            file=sys.stderr,
        )
        sys.exit(1)
    if args[:2] == ["get", "persistentvolume"]:
        name = args[2]
        if name == "pv-a":
            emit(pv_a)
        elif name == "pv-b":
            emit(pv_b)
        else:
            sys.exit(1)
        sys.exit(0)
    if args[:2] == ["get", "events"]:
        cross_name_file = state_dir / "cross_pvc_pod"
        if not cross_name_file.exists():
            emit({{"items": []}})
        elif scenario == "cross_tenant_pvc_mounted":
            emit({{"items": []}})
        else:
            emit({{"items": [{{
                "reason": "FailedScheduling",
                "message": 'persistentvolumeclaim "pvc-b" not found',
            }}]}})
        sys.exit(0)
    if (
        args[:1] == ["get"]
        and "--ignore-not-found=true" in args
        and any(
            resource.startswith("pod/oce-api-loopback-relay-")
            or resource.startswith("networkpolicy/oce-api-loopback-relay-")
            for resource in args[1:]
        )
    ):
        if scenario == "tunnel_cleanup_failure":
            for resource in args[1:]:
                if resource.startswith("pod/oce-api-loopback-relay-"):
                    emit(resource)
                elif resource.startswith("networkpolicy/oce-api-loopback-relay-"):
                    emit(
                        "networkpolicy.networking.k8s.io/"
                        + resource.removeprefix("networkpolicy/")
                    )
        sys.exit(0)
    if args[:2] == ["get", "pod"] and "-o" in args:
        name = args[2]
        if name == "oce-live-validation-spoof":
            sys.exit(1)
        if name == "tenant-a-pod":
            get_count_file = state_dir / "tenant_a_get_count"
            get_count = (
                int(get_count_file.read_text())
                if get_count_file.exists()
                else 0
            ) + 1
            get_count_file.write_text(str(get_count))
            model_turns_file = state_dir / "model_call_count"
            # A same-name replacement of tenant A's runtime Pod once both model turns are done, which is
            # when the tool turn comes next.
            replaced_for_tool_turn = (
                scenario == "native_tool_pod_replaced"
                and model_turns_file.exists()
                and int(model_turns_file.read_text()) >= 2
            )
            if (
                scenario == "pod_uid_changed_before_exec" and get_count > 1
            ) or replaced_for_tool_turn:
                changed_pod = json.loads(json.dumps(pod_a))
                changed_pod["metadata"]["uid"] = "uid-a-substituted"
                emit(changed_pod)
            else:
                emit(pod_a)
        elif name == "tenant-a-replacement":
            emit(pod_a_new)
        elif name == "tenant-b-pod":
            emit(pod_b)
        elif (
            (state_dir / "cross_pvc_pod").exists()
            and name == (state_dir / "cross_pvc_pod").read_text()
        ):
            emit(cross_probe(name))
        elif (
            (state_dir / "ordinary_control_pod").exists()
            and name == (state_dir / "ordinary_control_pod").read_text()
        ):
            ordinary_get_file = state_dir / "ordinary_get_count"
            ordinary_gets = (
                int(ordinary_get_file.read_text())
                if ordinary_get_file.exists()
                else 0
            ) + 1
            ordinary_get_file.write_text(str(ordinary_gets))
            control = ordinary_control(name)
            # After the shape check, a same-name replacement carries another UID.
            if scenario == "ordinary_replaced_before_probe" and ordinary_gets > 1:
                control["metadata"]["uid"] = "uid-ordinary-replacement"
            emit(control)
        else:
            sys.exit(94)
        sys.exit(0)

    if args[:2] == ["get", "serviceaccount"]:
        emit({{
            "metadata": {{"annotations": {{}}}},
            "automountServiceAccountToken": False,
        }})
        sys.exit(0)

    if namespace == "openclaw-enterprise-agw" and args[:3] == ["get", "deployment", "agentgateway"]:
        emit({{
            "metadata": {{"generation": 4}},
            "spec": {{"template": {{"spec": {{"containers": [{{
                "name": "agentgateway",
                "readinessProbe": {{"httpGet": {{
                    "path": "/healthz/ready", "port": "health"
                }}}},
            }}]}}}}}},
            "status": {{
                "observedGeneration": 4,
                "replicas": 2,
                "updatedReplicas": 2,
                "readyReplicas": 2,
                "availableReplicas": 2,
            }},
        }})
        sys.exit(0)
    if namespace == "openclaw-enterprise-agw" and args[:2] == ["get", "pods"]:
        status = {{
            "phase": "Running",
            "containerStatuses": [{{
                "name": "agentgateway",
                "ready": True,
                "state": {{"running": {{}}}},
                "imageID": "containerd://sha256:" + "{AGENTGATEWAY_DIGEST}",
            }}],
        }}
        spec = {{"containers": [{{
            "name": "agentgateway",
            "image": "{AGENTGATEWAY_IMAGE}",
        }}]}}
        emit({{"items": [
            {{
                "metadata": {{"name": "agentgateway-0", "uid": "uid-agw-1"}},
                "spec": spec,
                "status": status,
            }},
            {{
                "metadata": {{"name": "agentgateway-1", "uid": "uid-agw-2"}},
                "spec": spec,
                "status": status,
            }},
        ]}})
        sys.exit(0)
    if namespace == "openclaw-enterprise-agw" and args[:1] == ["logs"]:
        if args[1] != "agentgateway-0":
            sys.exit(0)
        model_call_count = int(
            (state_dir / "model_call_count").read_text()
            if (state_dir / "model_call_count").exists()
            else "0"
        )
        for call_index in range(1, model_call_count + 1):
            trace_id = format(call_index, "032x")
            if scenario == "missing_agw_trace":
                trace_id = "f" * 32
            bedrock_model = (
                "amazon.nova-pro-v1:0"
                if scenario == "wrong_agw_model"
                else "amazon.nova-lite-v1:0"
            )
            fields = []
            if scenario != "missing_agw_span_id":
                fields.append('span.id="' + format(call_index, "016x") + '"')
            fields.extend([
                'trace.id="' + trace_id + '"',
                'gen_ai.provider.name="aws.bedrock"',
                'agw.ai.original_model="nova-lite"',
                'gen_ai.request.model="' + bedrock_model + '"',
                'http.status="200"',
            ])
            print(" ".join(fields))
        sys.exit(0)
    if namespace == "oce-system" and args[:2] == ["get", "pods"]:
        emit({{"items": [{{
            "metadata": {{
                "name": "oce-api-0",
                "uid": "uid-oce-api-1",
                "labels": {{"app.kubernetes.io/component": "api"}},
            }},
            "spec": {{"containers": [{{
                "name": "api",
                "image": "{OCE_API_IMAGE}",
            }}]}},
            "status": {{
                "phase": "Running",
                "podIP": "10.0.0.42",
                "conditions": [{{
                    "type": "Ready",
                    "status": "True",
                }}],
                "containerStatuses": [{{
                    "name": "api",
                    "ready": True,
                    "state": {{"running": {{}}}},
                    "imageID": "containerd://sha256:" + "{OCE_API_DIGEST}",
                }}],
            }},
        }}]}})
        sys.exit(0)

    if args[:1] == ["port-forward"]:
        if (
            namespace != "oce-system"
            or args[1:3] != ["--address=127.0.0.1", "service/openclaw-enterprise-api"]
            or len(args) != 4
        ):
            print("invalid OCE API port-forward", file=sys.stderr)
            sys.exit(100)
        local_port, remote_port = args[3].split(":", 1)
        if remote_port != "8080":
            print("invalid OCE API service port", file=sys.stderr)
            sys.exit(100)
        if scenario == "port_forward_early_exit":
            sys.exit(101)

        class OCEHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/console/":
                    revision = (
                        "f" * 40
                        if scenario == "wrong_oce_revision"
                        else "{OCE_SOURCE_REVISION}"
                    )
                    response = (
                        '<!doctype html><html><head>'
                        f'<meta name="occ-build-revision" content="{{revision}}" />'
                        '</head><body></body></html>'
                    ).encode()
                    self.send_response(200)
                    self.send_header("content-type", "text/html; charset=utf-8")
                    self.send_header("content-length", str(len(response)))
                    self.end_headers()
                    self.wfile.write(response)
                    return
                key = self.headers.get("x-api-key", "")
                own_a = (
                    key == "tenant-a-secret"
                    and "/ns_aaaaaaaa-" in self.path
                    and "/agt_aaaaaaaa-" in self.path
                )
                own_b = (
                    key == "tenant-b-secret"
                    and "/ns_bbbbbbbb-" in self.path
                    and "/agt_bbbbbbbb-" in self.path
                )
                if own_a or own_b:
                    namespace_match = re.search(r"/namespaces/([^/]+)/", self.path)
                    agent_match = re.search(r"/agents/([^/]+)$", self.path)
                    if namespace_match is None or agent_match is None:
                        self.send_error(400)
                        return
                    body = {{
                        "data": {{
                            "id": agent_match.group(1),
                            "namespaceId": namespace_match.group(1),
                        }}
                    }}
                    status = 200
                else:
                    code = "WRONG_CODE" if scenario == "wrong_cross_code" else "FORBIDDEN"
                    body = {{"error": {{"code": code, "message": "denied"}}}}
                    status = 403
                response = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(response)))
                self.end_headers()
                self.wfile.write(response)

            def log_message(self, _format, *_args):
                return

        server = http.server.HTTPServer(("127.0.0.1", int(local_port)), OCEHandler)
        (state_dir / "port_forward_pid").write_text(str(os.getpid()))
        (state_dir / "port_forward_started").write_text(
            f"127.0.0.1:{{local_port}}:8080"
        )
        if scenario != "port_forward_no_marker":
            print(
                f"Forwarding from 127.0.0.1:{{local_port}} -> 8080",
                file=sys.stderr,
                flush=True,
            )

        def stop_port_forward(_signum, _frame):
            (state_dir / "port_forward_stopped").write_text("SIGTERM")
            raise SystemExit(0)

        signal.signal(signal.SIGTERM, stop_port_forward)
        try:
            server.serve_forever()
        finally:
            server.server_close()
            if not (state_dir / "port_forward_stopped").exists():
                (state_dir / "port_forward_stopped").write_text("EXIT")
        sys.exit(0)

    if args[:1] == ["exec"]:
        pod_name = args[2] if args[1] == "-i" else args[1]
        remote = args[args.index("--") + 1:]
        if pod_name == "deployment/oce-validation-only-postgres":
            if (
                namespace != "oce-system"
                or remote[:5] != [
                    "psql",
                    "-U",
                    "oce_validation",
                    "-d",
                    "openclaw",
                ]
                or "ON_ERROR_STOP=1" not in remote
            ):
                print("invalid PostgreSQL isolation evidence command", file=sys.stderr)
                sys.exit(106)
            emit({{
                "appRoleRestricted": True,
                "applicationTableCount": 12,
                "rlsEnabledTableCount": (
                    1 if scenario == "database_rls_contract_changed" else 0
                ),
            }})
            sys.exit(0)
        if "__OCE_EXACT_POD_COMMAND__" in remote:
            expected_uid_argument = next(
                (
                    value
                    for value in remote
                    if value.startswith("OCE_EXPECTED_POD_UID=")
                ),
                "",
            )
            expected_uid = expected_uid_argument.partition("=")[2]
            actual_uids = {{
                "tenant-a-pod": "uid-a-old",
                "tenant-a-replacement": "uid-a-new",
                "tenant-b-pod": "uid-b",
            }}
            if scenario == "pod_uid_changed_inside_exec" and pod_name == "tenant-a-pod":
                actual_uids[pod_name] = "uid-a-substituted"
            ordinary_file = state_dir / "ordinary_control_pod"
            if ordinary_file.exists():
                actual_uids[ordinary_file.read_text()] = (
                    "uid-ordinary-replacement"
                    if scenario == "ordinary_replaced_inside_probe"
                    else "uid-ordinary-control"
                )
            if expected_uid != actual_uids.get(pod_name):
                print("pod UID changed inside container", file=sys.stderr)
                sys.exit(91)
            command_index = remote.index("__OCE_EXACT_POD_COMMAND__")
            remote = remote[command_index + 1:]
        joined = " ".join(remote)
        if "LIVE_AGENTGATEWAY_KEY_CONTRACT" in joined:
            if (
                namespace not in ("tenant-a-k8s", "tenant-b-k8s")
                or pod_name not in ("tenant-a-pod", "tenant-b-pod")
            ):
                print("invalid AgentGateway key probe target", file=sys.stderr)
                sys.exit(102)
            with (state_dir / "agentgateway_key_calls.jsonl").open("a") as calls:
                calls.write(json.dumps({{
                    "namespace": namespace,
                    "pod": pod_name,
                }}) + "\\n")
            no_key_status = 200 if scenario == "agw_missing_key_accepted" else 401
            wrong_key_status = 200 if scenario == "agw_wrong_key_accepted" else 403
            accepted_status = (
                403
                if scenario == "agw_correct_key_denied"
                or (
                    scenario == "agw_tenant_b_correct_key_denied"
                    and namespace == "tenant-b-k8s"
                )
                else 200
            )
            if scenario == "agw_key_malformed_output":
                print('{{"marker":')
                sys.exit(0)
            emit({{
                "marker": (
                    "WRONG_AGENTGATEWAY_KEY_CONTRACT"
                    if scenario == "agw_key_marker_missing"
                    else "LIVE_AGENTGATEWAY_KEY_CONTRACT"
                ),
                "noKeyStatus": no_key_status,
                "wrongKeyStatus": wrong_key_status,
                "acceptedStatus": accepted_status,
                "challengeMatch": scenario != "agw_key_challenge_mismatch",
            }})
            sys.exit(0)
        if "LIVE_NATIVE_TOOL_EXECUTION" in joined:
            # The tool turn runs in the exact tenant A runtime Pod, after the in-container UID check above.
            if (
                namespace != "tenant-a-k8s"
                or pod_name != "tenant-a-pod"
                or args[args.index("-c") + 1] != "gateway"
                or "__OCE_EXACT_POD_COMMAND__" not in args
                or "OCE_EXPECTED_POD_UID=uid-a-old" not in args
                or remote[:1] != ["env"]
                or "OCE_TEST_GATEWAY_PORT=8080" not in remote
                or any(
                    value.startswith(("OCE_TEST_NAMESPACE_ID=", "OCE_TEST_AGENT_ID="))
                    for value in remote
                )
            ):
                print("invalid native tool execution target", file=sys.stderr)
                sys.exit(103)
            (state_dir / "native_tool_execution").write_text(
                json.dumps({{
                    "namespace": namespace,
                    "pod": pod_name,
                    "container": args[args.index("-c") + 1],
                }})
            )
            if scenario == "native_tool_malformed_output":
                print('{{"marker":')
                sys.exit(0)
            if scenario == "native_tool_wrong_name":
                print("native transcript used the wrong tool", file=sys.stderr)
                sys.exit(105)
            emit({{
                "marker": (
                    "WRONG_NATIVE_TOOL_EXECUTION"
                    if scenario == "native_tool_marker_missing"
                    else "LIVE_NATIVE_TOOL_EXECUTION"
                ),
                "outcome": (
                    "error"
                    if scenario == "native_tool_outcome_error"
                    else "ok"
                ),
                "toolCallCount": (
                    0
                    if scenario == "native_tool_missing_exec_call"
                    else 1
                ),
                "execResultCount": (
                    0
                    if scenario == "native_tool_uncorrelated_result"
                    else 2 if scenario == "native_tool_harmless_retry" else 1
                ),
                "finalReplyCount": 1,
                "exactCommand": scenario != "native_tool_wrong_command",
                "resultMarker": scenario != "native_tool_result_marker_missing",
                "finalReply": scenario != "native_tool_wrong_final_reply",
                "runIdHash": (
                    "not-a-hash"
                    if scenario == "native_tool_invalid_run_hash"
                    else "d" * 64
                ),
            }})
            sys.exit(0)
        if "LIVE_GUEST_EVIDENCE" in joined:
            is_sandbox = namespace in ("tenant-a-k8s", "tenant-b-k8s")
            if namespace == "tenant-a-k8s":
                boot_id = "11111111-1111-4111-8111-111111111111"
            elif namespace == "tenant-b-k8s":
                boot_id = "22222222-2222-4222-8222-222222222222"
            elif namespace == "openclaw-enterprise-agw":
                boot_id = (
                    "11111111-1111-4111-8111-111111111111"
                    if scenario == "ordinary_shared_boot_id"
                    else "33333333-3333-4333-8333-333333333333"
                )
                if scenario == "ordinary_invalid_boot_id":
                    boot_id = "not-a-boot-id"
            else:
                print("invalid guest evidence target", file=sys.stderr)
                sys.exit(104)
            if is_sandbox:
                root = "/dev/vda1 ext4"
                disk_rows = [
                    "BLOCK:vda",
                    "PARTITION:252:0:2097152:vda",
                    "PARTITION:252:1:2096128:vda1",
                ]
            else:
                root = "overlay overlay"
                disk_rows = [
                    "BLOCK:nvme0n1",
                    "PARTITION:259:0:2097152:nvme0n1",
                    "PARTITION:259:1:2096128:nvme0n1p1",
                ]
            if scenario == "ordinary_sandbox_disk" and not is_sandbox:
                root = "/dev/vda1 ext4"
                disk_rows = [
                    "BLOCK:vda",
                    "PARTITION:252:0:2097152:vda",
                    "PARTITION:252:1:2096128:vda1",
                ]
            if scenario == "sandbox_non_virtio_disk" and namespace == "tenant-a-k8s":
                root = "/dev/nvme0n1p1 ext4"
                disk_rows = [
                    "BLOCK:nvme0n1",
                    "PARTITION:259:0:2097152:nvme0n1",
                    "PARTITION:259:1:2096128:nvme0n1p1",
                ]
            if scenario == "sandbox_missing_partition" and namespace == "tenant-a-k8s":
                disk_rows = ["BLOCK:vda"]
            if scenario == "sandbox_whole_disk_only" and namespace == "tenant-a-k8s":
                disk_rows = [
                    "BLOCK:vda",
                    "PARTITION:252:0:2097152:vda",
                ]
            if scenario == "ordinary_whole_disk_only" and not is_sandbox:
                disk_rows = [
                    "BLOCK:nvme0n1",
                    "PARTITION:259:0:2097152:nvme0n1",
                ]
            if scenario == "sandbox_malformed_partition" and namespace == "tenant-a-k8s":
                disk_rows = ["BLOCK:vda", "PARTITION:not-valid"]
            emit("\\n".join([
                "LIVE_GUEST_EVIDENCE",
                boot_id,
                "6.1.99",
                "x86_64",
                root,
                *disk_rows,
            ]))
            sys.exit(0)
        if "/v1/chat/completions" in joined:
            expected_port = 9090 if pod_name == "tenant-a-replacement" else 8080
            if f"OCE_TEST_GATEWAY_PORT={{expected_port}}" not in remote:
                print("native model probe did not use the pod HTTP port", file=sys.stderr)
                sys.exit(107)
            model_call_count_file = state_dir / "model_call_count"
            model_call_count = int(
                model_call_count_file.read_text()
                if model_call_count_file.exists()
                else "0"
            ) + 1
            model_call_count_file.write_text(str(model_call_count))
            emit({{
                "status": 200,
                "unauthenticatedStatus": (
                    200 if scenario == "native_unauthenticated_accepted" else 401
                ),
                "model": (
                    "openclaw/unexpected"
                    if scenario == "wrong_native_model"
                    else "openclaw/default"
                ),
                "requestId": (
                    "chatcmpl_00000000-0000-0000-0000-"
                    + format(model_call_count, "012x")
                ),
                "traceId": format(model_call_count, "032x"),
                "challengeMatch": scenario != "challenge_mismatch",
            }})
            sys.exit(0)
        if "persistent-ok" in joined and remote[:3] == ["sh", "-eu", "-c"]:
            (state_dir / "marker").write_text("persistent-ok")
            (state_dir / "ephemeral").write_text("ephemeral-old")
            sys.exit(0)
        if remote[:2] == ["rm", "-f"]:
            for marker in ("marker", "ephemeral"):
                (state_dir / marker).unlink(missing_ok=True)
            sys.exit(0)
        if remote[:1] == ["cat"]:
            if (state_dir / "marker").exists():
                print("persistent-ok")
                sys.exit(0)
            sys.exit(1)
        if remote[:2] == ["test", "-e"]:
            if pod_name == "tenant-a-replacement":
                sys.exit(1)
            sys.exit(0 if (state_dir / "ephemeral").exists() else 1)
        if remote[:3] == ["test", "!", "-e"]:
            clean = not (state_dir / "marker").exists() and not (state_dir / "ephemeral").exists()
            sys.exit(0 if clean else 1)
        if "LIVE_PEER_FORGED_IDENTITY" in joined:
            ordinary_file = state_dir / "ordinary_control_pod"
            probe_uid = next(
                (
                    value.partition("=")[2]
                    for value in args
                    if value.startswith("OCE_EXPECTED_POD_UID=")
                ),
                "",
            )
            if (
                "__OCE_EXACT_POD_COMMAND__" not in args
                or namespace != "openclaw-enterprise-agw"
                or not ordinary_file.exists()
                or pod_name != ordinary_file.read_text()
                or remote[:2] != ["node", "-e"]
                or remote[-1] != "8080"
            ):
                print("invalid forged identity probe", file=sys.stderr)
                sys.exit(108)
            with (state_dir / "forged_identity_calls.jsonl").open("a") as calls:
                calls.write(json.dumps({{
                    "target": remote[-2],
                    "port": remote[-1],
                    "expected_uid": probe_uid,
                }}) + "\\n")
            if scenario == "forged_identity_accepted":
                emit({{"marker": "LIVE_PEER_FORGED_IDENTITY", "result": "status", "status": 200}})
            elif scenario == "forged_identity_denied_401":
                emit({{"marker": "LIVE_PEER_FORGED_IDENTITY", "result": "status", "status": 401}})
            else:
                emit({{"marker": "LIVE_PEER_FORGED_IDENTITY", "result": "timeout"}})
            sys.exit(0)
        if "LIVE_IMDS_PROBE" in joined:
            if (
                "__OCE_EXACT_POD_COMMAND__" not in args
                or namespace not in ("tenant-a-k8s", "tenant-b-k8s")
                or pod_name not in ("tenant-a-pod", "tenant-b-pod")
                or remote[:2] != ["node", "-e"]
            ):
                print("invalid instance metadata probe", file=sys.stderr)
                sys.exit(109)
            with (state_dir / "imds_calls.jsonl").open("a") as calls:
                calls.write(json.dumps({{"namespace": namespace, "pod": pod_name}}) + "\\n")
            emit({{
                "marker": "LIVE_IMDS_PROBE",
                "result": "open" if scenario == "imds_reachable" else "timeout",
            }})
            sys.exit(0)
        print("unsupported fake exec", remote, file=sys.stderr)
        sys.exit(95)

    if args[:2] == ["create", "-f"]:
        manifest = Path(args[2]).read_text() if args[2] != "-" else sys.stdin.read()
        try:
            manifest_json = json.loads(manifest)
        except json.JSONDecodeError:
            manifest_json = None
        if isinstance(manifest_json, dict) and manifest_json.get("kind") == "Pod":
            metadata = manifest_json.get("metadata", {{}})
            name = metadata.get("name", "")
            if metadata.get("labels", {{}}).get(
                "openclaw.dev/validation"
            ) == "cross-tenant-pvc":
                expected_manifest = {{
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {{
                        "name": name,
                        "labels": {{
                            "app.kubernetes.io/managed-by":
                                "openclaw-enterprise-blueprint",
                            "openclaw.dev/validation": "cross-tenant-pvc",
                        }},
                    }},
                    "spec": {{
                        "automountServiceAccountToken": False,
                        "enableServiceLinks": False,
                        "restartPolicy": "Never",
                        "securityContext": {{
                            "runAsNonRoot": True,
                            "runAsUser": 1000,
                            "runAsGroup": 1000,
                            "seccompProfile": {{"type": "RuntimeDefault"}},
                        }},
                        "containers": [{{
                            "name": "cross-tenant-pvc",
                            "image": image,
                            "command": ["sh", "-c", "sleep 3600"],
                            "volumeMounts": [{{
                                "name": "cross-tenant-pvc",
                                "mountPath": "/cross-tenant",
                            }}],
                            "securityContext": {{
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "capabilities": {{"drop": ["ALL"]}},
                            }},
                        }}],
                        "volumes": [{{
                            "name": "cross-tenant-pvc",
                            "persistentVolumeClaim": {{
                                "claimName": "pvc-b",
                            }},
                        }}],
                    }},
                }}
                if (
                    namespace != "tenant-a-k8s"
                    or re.fullmatch(
                        r"oce-live-cross-pvc-[0-9]+", name
                    ) is None
                    or manifest_json != expected_manifest
                ):
                    print("invalid cross-tenant PVC probe", file=sys.stderr)
                    sys.exit(97)
                (state_dir / "cross_pvc_pod").write_text(name)
                emit(cross_probe(
                    name,
                    include_uid=scenario != "post_create_uid_failure",
                ))
            elif metadata.get("labels", {{}}).get(
                "openclaw.dev/validation"
            ) == "ordinary-pod-control":
                expected_manifest = ordinary_control(name)
                expected_manifest.pop("status")
                expected_manifest["metadata"].pop("uid", None)
                expected_manifest["spec"].pop("runtimeClassName", None)
                expected_manifest["spec"].pop("volumes", None)
                if (
                    namespace != "openclaw-enterprise-agw"
                    or re.fullmatch(r"oce-live-ordinary-[0-9]+", name) is None
                    or manifest_json != expected_manifest
                ):
                    print("invalid ordinary control pod", file=sys.stderr)
                    sys.exit(97)
                (state_dir / "ordinary_control_manifest.json").write_text(
                    json.dumps(manifest_json, sort_keys=True)
                )
                (state_dir / "ordinary_control_pod").write_text(name)
                emit(ordinary_control(
                    name,
                    include_uid=(
                        scenario != "ordinary_post_create_uid_failure"
                    ),
                ))
            else:
                print("unsupported fake pod manifest", file=sys.stderr)
                sys.exit(97)
        else:
            print("unsupported fake create manifest", file=sys.stderr)
            sys.exit(97)
        sys.exit(0)
    if args[:2] == ["get", "configmap"]:
        sys.exit(1)
    if args[:2] == ["create", "configmap"]:
        print("denied: admission caller is not an allowed controller identity for this resource", file=sys.stderr)
        sys.exit(1)
    if args[:2] == ["create", "--dry-run=server"]:
        print("denied: admission caller is not an allowed controller identity for this resource", file=sys.stderr)
        sys.exit(1)
    if args[:2] == ["replace", "--raw"]:
        assert len(args) == 5 and args[3] == "-f", args
        assert args[2] == (
            "/api/v1/namespaces/tenant-a-k8s/pods/tenant-a-pod/"
            "ephemeralcontainers?dryRun=All"
        ), args
        payload_path = Path(args[4])
        stat = payload_path.lstat()
        assert payload_path.is_file() and not payload_path.is_symlink()
        assert stat.st_uid == os.getuid() and stat.st_nlink == 1
        assert stat.st_mode & 0o777 == 0o600
        assert payload_path.parent.stat().st_mode & 0o777 == 0o700
        assert payload_path.parent.name.startswith("oce-live-validation.")
        payload = json.loads(payload_path.read_text())
        expected = json.loads(json.dumps(pod_a))
        expected.pop("status", None)
        expected["metadata"].pop("managedFields", None)
        expected["spec"]["ephemeralContainers"] = [{{
            "name": "live-validation-debug",
            "image": image,
            "imagePullPolicy": "IfNotPresent",
            "targetContainerName": "gateway",
            "command": ["sh", "-c", "true"],
            "securityContext": {{
                "runAsNonRoot": True,
                "runAsUser": 1000,
                "runAsGroup": 1000,
                "allowPrivilegeEscalation": False,
                "readOnlyRootFilesystem": True,
                "capabilities": {{"drop": ["ALL"]}},
                "seccompProfile": {{"type": "RuntimeDefault"}},
            }},
        }}]
        assert payload["apiVersion"] == "v1" and payload["kind"] == "Pod"
        assert payload["metadata"]["uid"] == "uid-a-old"
        assert payload["metadata"]["name"] == "tenant-a-pod"
        assert payload["metadata"]["namespace"] == "tenant-a-k8s"
        assert payload == expected
        (state_dir / "ephemeral_debug_manifest.json").write_text(json.dumps(payload))
        if scenario == "ephemeral_cli_error":
            print("error: unsupported synthetic CLI operation", file=sys.stderr)
            sys.exit(2)
        if scenario == "ephemeral_wrong_denial":
            print("denied: synthetic unrelated admission rule", file=sys.stderr)
            sys.exit(1)
        if scenario == "ephemeral_unexpected_success":
            emit(payload)
            sys.exit(0)
        print(
            "denied: ephemeral containers are not permitted in OpenClaw Enterprise managed namespaces",
            file=sys.stderr,
        )
        sys.exit(1)
    if args[:1] == ["debug"]:
        print("error: unknown flag: --dry-run", file=sys.stderr)
        sys.exit(1)
    if args[:2] == ["get", "replicaset"]:
        emit({{
            "metadata": {{"ownerReferences": [{{
                "kind": "Deployment",
                "name": "tenant-a-controller",
                "controller": True,
            }}]}}
        }})
        sys.exit(0)
    if args[:1] == ["delete"] and any(value.startswith("--raw=") for value in args):
        raw = next(value.removeprefix("--raw=") for value in args if value.startswith("--raw="))
        options_path = Path(args[args.index("-f") + 1])
        options = json.loads(options_path.read_text())
        supplied_uid = options.get("preconditions", {{}}).get("uid")
        match = re.fullmatch(r"/api/v1/namespaces/([^/]+)/pods/([^/]+)", raw)
        if match is None:
            print("invalid raw pod delete path", file=sys.stderr)
            sys.exit(99)
        delete_namespace, pod_name = match.groups()
        cross_file = state_dir / "cross_pvc_pod"
        ordinary_file = state_dir / "ordinary_control_pod"
        if pod_name == "tenant-a-pod":
            expected_uid = "uid-a-old"
            expected_namespace = "tenant-a-k8s"
            if scenario == "uid_precondition_rejected":
                print("Conflict: pod UID precondition failed", file=sys.stderr)
                sys.exit(1)
            (state_dir / "deleted").write_text(pod_name)
            (state_dir / "deleted_uid").write_text(supplied_uid or "")
            (state_dir / "ephemeral").unlink(missing_ok=True)
        elif cross_file.exists() and pod_name == cross_file.read_text():
            expected_uid = "uid-cross-pvc"
            expected_namespace = "tenant-a-k8s"
            (state_dir / "cross_deleted_uid").write_text(supplied_uid or "")
        elif ordinary_file.exists() and pod_name == ordinary_file.read_text():
            expected_uid = "uid-ordinary-control"
            expected_namespace = "openclaw-enterprise-agw"
            (state_dir / "ordinary_deleted_uid").write_text(supplied_uid or "")
            if scenario == "ordinary_uid_precondition_rejected":
                print("Conflict: pod UID precondition failed", file=sys.stderr)
                sys.exit(1)
        else:
            print("unexpected pod delete target", file=sys.stderr)
            sys.exit(99)
        if (
            delete_namespace != expected_namespace
            or supplied_uid != expected_uid
        ):
            print("Conflict: pod UID precondition failed", file=sys.stderr)
            sys.exit(1)
        if cross_file.exists() and pod_name == cross_file.read_text():
            cross_file.unlink()
        if ordinary_file.exists() and pod_name == ordinary_file.read_text():
            ordinary_file.unlink()
        sys.exit(0)
    if args[:1] == ["wait"] and "--for=condition=Ready" in args:
        pod_name = next(
            value.removeprefix("pod/")
            for value in args
            if value.startswith("pod/")
        )
        ordinary_file = state_dir / "ordinary_control_pod"
        if (
            not ordinary_file.exists()
            or ordinary_file.read_text() != pod_name
            or namespace != "openclaw-enterprise-agw"
        ):
            print("unexpected ready wait target", file=sys.stderr)
            sys.exit(99)
        sys.exit(1 if scenario == "ordinary_not_ready" else 0)
    if args[:1] == ["wait"] and "--for=delete" in args:
        pod_name = next(value.removeprefix("pod/") for value in args if value.startswith("pod/"))
        cross_file = state_dir / "cross_pvc_pod"
        ordinary_file = state_dir / "ordinary_control_pod"
        if cross_file.exists() and cross_file.read_text() == pod_name:
            sys.exit(1)
        if ordinary_file.exists() and ordinary_file.read_text() == pod_name:
            sys.exit(1)
        sys.exit(0)
    if args[:2] == ["delete", "pod"]:
        print("direct pod deletion is not allowed by this test harness", file=sys.stderr)
        sys.exit(99)
    if args[:2] == ["get", "pods"] and namespace == "tenant-a-k8s":
        emit({{"items": [pod_a_new]}})
        sys.exit(0)
    if args[:2] == ["rollout", "status"]:
        sys.exit(0)

    print("unsupported fake kubectl command", namespace, args, file=sys.stderr)
    sys.exit(96)
    """
)

FAKE_GIT = textwrap.dedent(
    f"""\
    #!/usr/bin/env python3
    import os
    import sys

    args = sys.argv[1:]
    if args == ["--version"]:
        print("git version 2.50.0")
    elif len(args) >= 3 and args[0] == "-C":
        operation = args[2:]
        if operation == ["rev-parse", "--show-toplevel"]:
            print({str(ROOT)!r})
        elif operation == ["rev-parse", "--verify", "HEAD^{{commit}}"]:
            print({GIT_REVISION!r})
        elif operation == ["status", "--porcelain", "--untracked-files=normal"]:
            if os.environ.get("FAKE_SCENARIO") == "dirty_worktree":
                print(" M examples/ai-agents/openclaw-enterprise/README.md")
        elif operation == ["cat-file", "-e", {GIT_REVISION!r} + "^{{commit}}"]:
            pass
        elif operation == ["merge-base", "--is-ancestor", {GIT_REVISION!r}, {GIT_REVISION!r}]:
            pass
        elif operation == [
            "ls-tree", "-r", "-z", "--full-tree", {GIT_REVISION!r}, "--",
            "examples/ai-agents/openclaw-enterprise/adapter",
            "examples/ai-agents/openclaw-enterprise/ownership-helper",
            "examples/ai-agents/openclaw-enterprise/build",
        ]:
            for path in (
                "adapter/adapter.py", "ownership-helper/main.go",
                "build/controller-runtime.Dockerfile",
            ):
                sys.stdout.buffer.write(
                    ("100644 blob " + "a" * 40 + "\\t"
                     + "examples/ai-agents/openclaw-enterprise/" + path + "\\0").encode()
                )
        else:
            raise SystemExit(f"unsupported fake git command: {{args}}")
    else:
        raise SystemExit(f"unsupported fake git command: {{args}}")
    """
)

FAKE_CURL = textwrap.dedent(
    f"""\
    #!/usr/bin/env python3
    import json
    import os
    import sys
    from pathlib import Path

    args = sys.argv[1:]
    output = Path(args[args.index("--output") + 1])
    revision = (
        "e" * 40
        if os.environ.get("FAKE_SCENARIO") == "image_revision_mismatch"
        else "{GIT_REVISION}"
    )
    output.write_text(json.dumps({{
        "architecture": "amd64",
        "config": {{
            "Labels": {{"org.opencontainers.image.revision": revision}},
        }},
    }}))
    """
)

FAKE_OCE_API_TUNNEL = textwrap.dedent(
    """\
    #!/usr/bin/env bash
    set -Eeuo pipefail
    umask 077

    kube_context=""
    namespace=""
    local_port=""
    startup_timeout_seconds=""
    cleanup_timeout_seconds=""
    ready_file=""
    state_file=""
    relay_name="oce-api-loopback-relay-0123456789abcdef"
    egress_policy="${relay_name}-egress"
    api_ingress_policy="${relay_name}-api-ingress"
    port_forward_pid=""
    port_forward_log=""

    write_state() {
      local cleanup_status="$1"
      jq -cn \
        --arg namespace "$namespace" \
        --arg relayPod "$relay_name" \
        --arg egressPolicy "$egress_policy" \
        --arg apiIngressPolicy "$api_ingress_policy" \
        --arg cleanupStatus "$cleanup_status" \
        '{
          namespace: $namespace,
          relayPod: $relayPod,
          egressPolicy: $egressPolicy,
          apiIngressPolicy: $apiIngressPolicy,
          cleanupStatus: $cleanupStatus
        }' >"$state_file"
      chmod 600 "$state_file"
    }

    cleanup() {
      local status=$?
      trap - EXIT HUP INT TERM
      if [[ -n "$port_forward_pid" ]] &&
        kill -0 "$port_forward_pid" 2>/dev/null; then
        kill -TERM "$port_forward_pid" 2>/dev/null || true
        wait "$port_forward_pid" 2>/dev/null || true
      fi
      [[ -z "$port_forward_log" ]] || rm -f -- "$port_forward_log"
      if [[ "${FAKE_SCENARIO:-pass}" == "tunnel_cleanup_failure" ]]; then
        write_state failed
        exit 70
      fi
      write_state complete
      exit "$status"
    }

    while (($#)); do
      case "$1" in
        --kube-context)
          kube_context="$2"
          shift 2
          ;;
        --namespace)
          namespace="$2"
          shift 2
          ;;
        --local-port)
          local_port="$2"
          shift 2
          ;;
        --startup-timeout-seconds)
          startup_timeout_seconds="$2"
          shift 2
          ;;
        --cleanup-timeout-seconds)
          cleanup_timeout_seconds="$2"
          shift 2
          ;;
        --ready-file)
          ready_file="$2"
          shift 2
          ;;
        --state-file)
          state_file="$2"
          shift 2
          ;;
        *)
          exit 98
          ;;
      esac
    done

    trap cleanup EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    write_state pending

    port_forward_log="$(mktemp)"
    chmod 600 "$port_forward_log"
    kubectl --context "$kube_context" -n "$namespace" port-forward \
      --address=127.0.0.1 \
      service/openclaw-enterprise-api \
      "${local_port}:8080" >"$port_forward_log" 2>&1 &
    port_forward_pid=$!

    forwarding_line="Forwarding from 127.0.0.1:${local_port} -> 8080"
    tunnel_ready="false"
    for ((attempt = 0; attempt < startup_timeout_seconds * 10; attempt += 1)); do
      if ! kill -0 "$port_forward_pid" 2>/dev/null; then
        set +e
        wait "$port_forward_pid"
        status=$?
        set -e
        port_forward_pid=""
        exit "$status"
      fi
      if grep -Fqx "$forwarding_line" "$port_forward_log"; then
        printf 'Forwarding from 127.0.0.1:%s -> 18080\n' "$local_port" >"$ready_file"
        chmod 600 "$ready_file"
        tunnel_ready="true"
        break
      fi
      sleep 0.1
    done
    [[ "$tunnel_ready" == "true" ]] || exit 1

    set +e
    while kill -0 "$port_forward_pid" 2>/dev/null; do
      sleep 0.1
    done
    wait "$port_forward_pid"
    status=$?
    set -e
    port_forward_pid=""
    exit "$status"
    """
)


def _make_fake_commands(tmp_path: Path) -> tuple[Path, Path]:
    fake_bin = tmp_path / "bin"
    state_dir = tmp_path / "state"
    fake_bin.mkdir()
    state_dir.mkdir()
    for name in ("aws", "kubectl"):
        command = fake_bin / name
        command.write_text(FAKE_COMMAND)
        command.chmod(0o755)
    git_command = fake_bin / "git"
    git_command.write_text(FAKE_GIT)
    git_command.chmod(0o755)
    curl_command = fake_bin / "curl"
    curl_command.write_text(FAKE_CURL)
    curl_command.chmod(0o755)
    tunnel_command = fake_bin / "oce-api-tunnel"
    tunnel_command.write_text(FAKE_OCE_API_TUNNEL)
    tunnel_command.chmod(0o755)
    return fake_bin, state_dir


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _arguments(tmp_path: Path) -> list[str]:
    credential_a = tmp_path / "tenant-a.key"
    credential_b = tmp_path / "tenant-b.key"
    credential_a.write_text(json.dumps({"data": {"key": "tenant-a-secret"}}))
    credential_b.write_text(json.dumps({"data": {"key": "tenant-b-secret"}}))
    credential_a.chmod(0o600)
    credential_b.chmod(0o600)
    return [
        "--account-id",
        "123456789012",
        "--region",
        "us-west-2",
        "--cluster",
        "explicit-cluster",
        "--kube-context",
        "explicit-context",
        "--tenant-a-namespace",
        "tenant-a-k8s",
        "--tenant-a-pod",
        "tenant-a-pod",
        "--tenant-a-container",
        "gateway",
        "--tenant-b-namespace",
        "tenant-b-k8s",
        "--tenant-b-pod",
        "tenant-b-pod",
        "--tenant-b-container",
        "gateway",
        "--runtime-image",
        RUNTIME_IMAGE,
        "--oce-api-local-port",
        str(_free_loopback_port()),
        "--oce-system-namespace",
        "oce-system",
        "--oce-source-revision",
        OCE_SOURCE_REVISION,
        "--tenant-a-oce-namespace",
        "ns_aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "--tenant-a-agent-id",
        "agt_aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "--tenant-a-credential-file",
        str(credential_a),
        "--tenant-b-oce-namespace",
        "ns_bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "--tenant-b-agent-id",
        "agt_bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "--tenant-b-credential-file",
        str(credential_b),
        "--evidence-dir",
        str(tmp_path / "evidence"),
        "--confirm-pod-replacement",
        "--timeout-seconds",
        "10",
    ]


def _run(
    tmp_path: Path,
    scenario: str = "pass",
    kms_key_id: str | None = None,
    trace: bool = False,
) -> subprocess.CompletedProcess[str]:
    timeout = (
        180
        if scenario in {"wrong_agw_model", "missing_agw_trace", "missing_agw_span_id"}
        else 90
    )
    fake_bin, state_dir = _make_fake_commands(tmp_path)
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env['PATH']}"
    env["FAKE_STATE_DIR"] = str(state_dir)
    env["FAKE_SCENARIO"] = scenario
    env["OCE_API_TUNNEL_SCRIPT"] = str(fake_bin / "oce-api-tunnel")
    env["OCE_API_TUNNEL_STARTUP_TIMEOUT_SECONDS"] = "2"
    arguments = _arguments(tmp_path)
    if kms_key_id is not None:
        arguments.extend(["--kms-signing-key-id", kms_key_id])
    command = [BASH, "-x", str(SCRIPT)] if trace else [str(SCRIPT)]
    return subprocess.run(
        [*command, *arguments],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
    )


def _evaluate_native_history(
    messages: list[object],
) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
    payload = {
        "history": {"messages": messages},
        "nonce": "nonce-123",
        "runId": "run-123",
        "exactCommand": "printf TOOL_nonce-123",
        "toolMarker": "TOOL_nonce-123",
        "finalMarker": "DONE_nonce-123",
    }
    program = """
      import { readFileSync } from "node:fs";
      const { evaluateNativeToolHistory } = await import(process.argv[1]);
      const payload = JSON.parse(readFileSync(0, "utf8"));
      try {
        const evidence = evaluateNativeToolHistory(payload);
        process.stdout.write(JSON.stringify({ ok: true, evidence }));
      } catch (error) {
        process.stdout.write(JSON.stringify({ ok: false, error: error.message }));
        process.exitCode = 2;
      }
    """
    result = subprocess.run(
        [
            NODE,
            "--input-type=module",
            "-e",
            program,
            NATIVE_HISTORY_EVALUATOR.as_uri(),
        ],
        input=json.dumps(payload),
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return result, json.loads(result.stdout)


def _valid_native_history() -> list[object]:
    run = {"runId": "run-123"}
    return [
        {
            "role": "user",
            "content": "Run the check for nonce-123",
            "__openclaw": run,
        },
        {
            "role": "assistant",
            "content": [
                {
                    "type": "toolCall",
                    "id": "call-1",
                    "name": "exec",
                    "arguments": {"command": "printf TOOL_nonce-123"},
                }
            ],
            "__openclaw": run,
        },
        {
            "role": "toolResult",
            "toolCallId": "call-1",
            "toolName": "exec",
            "isError": False,
            "content": "TOOL_nonce-123",
            "__openclaw": run,
        },
        {
            "role": "assistant",
            "content": "DONE_nonce-123",
            "__openclaw": run,
        },
    ]


def test_native_history_evaluator_accepts_harmless_retries_and_extra_messages() -> None:
    valid = _valid_native_history()
    messages = [
        {"role": "system", "content": "session metadata"},
        valid[0],
        {"role": "assistant", "content": "Working on it"},
        valid[1],
        json.loads(json.dumps(valid[1])),
        valid[2],
        json.loads(json.dumps(valid[2])),
        valid[3],
    ]

    result, output = _evaluate_native_history(messages)

    assert result.returncode == 0, result.stderr
    assert output == {
        "ok": True,
        "evidence": {
            "toolCallCount": 1,
            "execResultCount": 2,
            "finalReplyCount": 1,
        },
    }


def test_native_history_evaluator_accepts_thinking_before_exact_final_reply() -> None:
    messages = _valid_native_history()
    messages[-1]["content"] = [
        {
            "type": "thinking",
            "thinking": "The exec result matches the requested marker.",
        },
        {"type": "text", "text": "DONE_nonce-123"},
    ]

    result, output = _evaluate_native_history(messages)

    assert result.returncode == 0, result.stderr
    assert output == {
        "ok": True,
        "evidence": {"toolCallCount": 1, "execResultCount": 1, "finalReplyCount": 1},
    }


@pytest.mark.parametrize(
    "block",
    [
        {"type": "thinking"},
        {"type": "thinking", "thinking": None},
        {"type": "thinking", "thinking": 123},
        {"type": "thinking", "thinking": {"text": "DONE_nonce-123"}},
        {"type": "reasoning", "text": "synthetic reasoning"},
        {"type": "image", "text": "DONE_nonce-123"},
        {"type": "text", "text": None},
        None,
        [],
    ],
)
def test_native_history_evaluator_rejects_malformed_or_unknown_final_blocks(
    block: object,
) -> None:
    messages = _valid_native_history()
    messages[-1]["content"] = [block, {"type": "text", "text": "DONE_nonce-123"}]

    result, output = _evaluate_native_history(messages)

    assert result.returncode == 2
    assert output["ok"] is False
    assert output["error"] in {
        "unsupported transcript content shape",
        "malformed assistant content block",
    }


@pytest.mark.parametrize(
    "mutation",
    [
        "wrong_final",
        "thinking_only",
        "wrong_command",
        "uncorrelated_result",
        "failed_exec",
    ],
)
def test_thinking_final_cannot_bypass_native_execution_guards(mutation: str) -> None:
    messages = _valid_native_history()
    messages[-1]["content"] = [
        {"type": "thinking", "thinking": "DONE_nonce-123"},
        {"type": "text", "text": "DONE_nonce-123"},
    ]
    if mutation == "wrong_final":
        messages[-1]["content"][1]["text"] = "WRONG"
    elif mutation == "thinking_only":
        messages[-1]["content"].pop()
    elif mutation == "wrong_command":
        messages[1]["content"][0]["arguments"]["command"] = "printf WRONG"
    elif mutation == "uncorrelated_result":
        messages[2]["toolCallId"] = "call-other"
    elif mutation == "failed_exec":
        messages[2]["isError"] = True

    result, output = _evaluate_native_history(messages)

    if mutation in {"wrong_final", "thinking_only"}:
        assert result.returncode == 0, result.stderr
        assert output == {"ok": True, "evidence": None}
    else:
        assert result.returncode == 2
        assert output["ok"] is False


@pytest.mark.parametrize("index", [0, 2])
def test_thinking_blocks_remain_invalid_in_user_and_exec_result(index: int) -> None:
    messages = _valid_native_history()
    text = messages[index]["content"]
    messages[index]["content"] = [
        {"type": "thinking", "thinking": "synthetic"},
        {"type": "text", "text": text},
    ]

    result, output = _evaluate_native_history(messages)

    assert result.returncode == 2
    assert output == {"ok": False, "error": "unsupported transcript content shape"}


@pytest.mark.parametrize(
    "mutate, expected_error",
    [
        (
            lambda messages: messages[1]["content"].__setitem__(0, None),
            "malformed assistant content block",
        ),
        (
            lambda messages: messages[1]["content"][0]["arguments"].__setitem__(
                "command", "printf WRONG"
            ),
            "unexpected exec tool call",
        ),
        (
            lambda messages: messages[2].__setitem__("toolCallId", "call-other"),
            "uncorrelated exec tool result",
        ),
        (
            lambda messages: messages[2].__setitem__("isError", True),
            "exec tool result did not prove success",
        ),
        (
            lambda messages: messages[2].__setitem__("isError", None),
            "exec tool result did not prove success",
        ),
        (
            lambda messages: messages[2].__setitem__(
                "content",
                {
                    "command": "printf TOOL_nonce-123",
                    "output": "TOOL_nonce-123",
                },
            ),
            "unsupported transcript content shape",
        ),
        (
            lambda messages: messages[2].__setitem__(
                "content", "prefix TOOL_nonce-123 suffix"
            ),
            "exec tool result did not prove success",
        ),
    ],
)
def test_native_history_evaluator_rejects_malformed_or_inconsistent_evidence(
    mutate, expected_error: str
) -> None:
    messages = _valid_native_history()
    mutate(messages)

    result, output = _evaluate_native_history(messages)

    assert result.returncode == 2
    assert output == {"ok": False, "error": expected_error}


def test_native_history_evaluator_rejects_multiple_distinct_tool_calls() -> None:
    messages = _valid_native_history()
    messages.insert(
        2,
        {
            "role": "assistant",
            "content": [
                {
                    "type": "toolCall",
                    "id": "call-2",
                    "name": "exec",
                    "arguments": {"command": "printf TOOL_nonce-123"},
                }
            ],
            "__openclaw": {"runId": "run-123"},
        },
    )

    result, output = _evaluate_native_history(messages)

    assert result.returncode == 2
    assert output == {"ok": False, "error": "unexpected tool-call count"}


def test_native_history_evaluator_rejects_multiple_exact_final_replies() -> None:
    messages = _valid_native_history()
    messages.append(json.loads(json.dumps(messages[-1])))

    result, output = _evaluate_native_history(messages)

    assert result.returncode == 2
    assert output == {"ok": False, "error": "unexpected final reply count"}


def test_native_history_evaluator_does_not_accept_mismatched_run_ids() -> None:
    messages = _valid_native_history()
    for message in messages[1:]:
        message["__openclaw"] = {"runId": "run-other"}

    result, output = _evaluate_native_history(messages)

    assert result.returncode == 0, result.stderr
    assert output == {"ok": True, "evidence": None}


def test_native_history_evaluator_requires_the_final_nonce() -> None:
    messages = _valid_native_history()[:-1]

    result, output = _evaluate_native_history(messages)

    assert result.returncode == 0, result.stderr
    assert output == {"ok": True, "evidence": None}


def test_fake_live_run_accepts_harmless_native_tool_retry(tmp_path: Path) -> None:
    result = _run(tmp_path, "native_tool_harmless_retry")

    assert result.returncode == 0, result.stderr
    evidence = (tmp_path / "evidence" / "live-validation-evidence.txt").read_text()
    assert "PASS\tnative-openclaw-tool-execution\t" in evidence
    assert "RESULT\tPASS" in evidence


def test_requires_every_explicit_target_and_replacement_confirmation(
    tmp_path: Path,
) -> None:
    result = subprocess.run(
        [str(SCRIPT), "--region", "us-west-2"],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode != 0
    assert "missing required option" in result.stderr
    assert not (tmp_path / "evidence").exists()


def test_requires_an_explicit_unprivileged_loopback_port(tmp_path: Path) -> None:
    arguments = _arguments(tmp_path)
    port_index = arguments.index("--oce-api-local-port")
    del arguments[port_index : port_index + 2]

    result = subprocess.run(
        [str(SCRIPT), *arguments],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode != 0
    assert "missing required option" in result.stderr
    assert not (tmp_path / "evidence").exists()


def test_refused_rerun_preserves_existing_evidence_and_signatures(
    tmp_path: Path,
) -> None:
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    original_artifacts = {
        "live-validation-evidence.txt": (
            b"PASS\tprior-run\tpreserve me\nFAIL\tprior-check\toriginal failure row\n"
        ),
        "live-validation-manifest.sha256": b"prior manifest\n",
        "live-validation-evidence.sig.b64": b"prior signature\n",
    }
    for name, content in original_artifacts.items():
        (evidence_dir / name).write_bytes(content)

    result = _run(tmp_path)

    assert result.returncode != 0
    assert "evidence directory already exists" in result.stderr
    for name, content in original_artifacts.items():
        assert (evidence_dir / name).read_bytes() == content
    assert not list(evidence_dir.glob(".live-validation-*"))


def test_rejects_group_or_other_writable_evidence_parent(tmp_path: Path) -> None:
    fake_bin, state_dir = _make_fake_commands(tmp_path)
    arguments = _arguments(tmp_path)
    tmp_path.chmod(0o777)
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env['PATH']}"
    env["FAKE_STATE_DIR"] = str(state_dir)

    result = subprocess.run(
        [str(SCRIPT), *arguments],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=20,
    )

    assert result.returncode != 0
    assert "evidence parent directory is not private" in result.stderr
    assert not (tmp_path / "evidence").exists()
    assert not (state_dir / "commands.jsonl").exists()


def test_accepts_raw_one_line_service_keys_for_secret_manager_exports(
    tmp_path: Path,
) -> None:
    arguments = _arguments(tmp_path)
    for tenant in ("a", "b"):
        credential = tmp_path / f"tenant-{tenant}.key"
        credential.write_text(f"tenant-{tenant}-secret")
        credential.chmod(0o600)

    fake_bin, state_dir = _make_fake_commands(tmp_path)
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env['PATH']}"
    env["FAKE_STATE_DIR"] = str(state_dir)
    env["OCE_API_TUNNEL_SCRIPT"] = str(fake_bin / "oce-api-tunnel")
    result = subprocess.run(
        [str(SCRIPT), *arguments],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=90,
    )

    assert result.returncode == 0, result.stderr


def test_forged_identity_refused_with_401_passes(tmp_path: Path) -> None:
    result = _run(tmp_path, "forged_identity_denied_401")

    assert result.returncode == 0, result.stderr
    evidence = (tmp_path / "evidence" / "live-validation-evidence.txt").read_text()
    assert "PASS\ttenant-gateway-peer-forged-identity\t" in evidence
    assert "PASS\tnative-openclaw-tool-execution\t" in evidence
    assert "PASS\toce-api-loopback-tunnel\t" in evidence
    assert "RESULT\tPASS" in evidence


def test_fake_live_run_accepts_valid_runtime_mounts_and_sanitizes_evidence(
    tmp_path: Path,
) -> None:
    result = _run(tmp_path)

    assert result.returncode == 0, result.stderr
    evidence = (tmp_path / "evidence" / "live-validation-evidence.txt").read_text()
    assert "RESULT\tPASS" in evidence
    assert f"EVIDENCE\toce-source-revision\t{OCE_SOURCE_REVISION}" in evidence
    assert f"EVIDENCE\toce-deployed-source-revision\t{OCE_SOURCE_REVISION}" in evidence
    assert (
        f"EVIDENCE\tvalidator-sha256\t{hashlib.sha256(SCRIPT.read_bytes()).hexdigest()}"
        in evidence
    )
    assert f"EVIDENCE\tgit-revision\t{GIT_REVISION}" in evidence
    assert f"EVIDENCE\timage-build-revision\t{GIT_REVISION}" in evidence
    cluster_arn = "arn:aws:eks:us-west-2:123456789012:cluster/explicit-cluster"
    assert (
        f"EVIDENCE\tcluster-arn-sha256\t"
        f"{hashlib.sha256(cluster_arn.encode()).hexdigest()}"
    ) in evidence
    assert (
        "EVIDENCE\tworkload-image-tenant-a\t"
        f"uid=uid-a-old container=gateway digest=sha256:{DIGEST}"
    ) in evidence
    assert (
        "EVIDENCE\tworkload-image-tenant-a-replacement\t"
        f"uid=uid-a-new container=gateway digest=sha256:{DIGEST}"
    ) in evidence
    assert (
        "EVIDENCE\tworkload-image-tenant-b\t"
        f"uid=uid-b container=gateway digest=sha256:{DIGEST}"
    ) in evidence
    assert (
        "EVIDENCE\tworkload-image-agentgateway-1\t"
        "uid=uid-agw-1 container=agentgateway digest=sha256:" + ("b" * 64)
    ) in evidence
    assert (
        "EVIDENCE\tworkload-image-oce-system-1\t"
        "uid=uid-oce-api-1 container=api digest=sha256:" + ("c" * 64)
    ) in evidence
    assert (
        "EVIDENCE\timage-source-revision-tenant-a-1\t"
        f"openclaw-enterprise/runtime@sha256:{DIGEST} revision={GIT_REVISION}"
    ) in evidence
    for call_index, alias in enumerate(
        ("tenant-a", "tenant-b", "tenant-a-replacement"), start=1
    ):
        trace_id = format(call_index, "032x")
        native_request_id = "chatcmpl_00000000-0000-0000-0000-" + format(
            call_index, "012x"
        )
        span_ids_json = json.dumps([format(call_index, "016x")], separators=(",", ":"))
        assert (
            f"EVIDENCE\tnative-model-correlation-{alias}\t"
            f"trace-id-sha256={hashlib.sha256(trace_id.encode()).hexdigest()} "
            "native-request-id-sha256="
            f"{hashlib.sha256(native_request_id.encode()).hexdigest()} "
            "gateway-span-ids-sha256="
            f"{hashlib.sha256(span_ids_json.encode()).hexdigest()} "
            "native-model=openclaw/default gateway-model=nova-lite "
            "bedrock-model=amazon.nova-lite-v1:0"
        ) in evidence
        assert trace_id not in evidence
        assert native_request_id not in evidence
    assert "EVIDENCE\ttool-version-aws\taws-cli/2.31.0" in evidence
    assert "EVIDENCE\ttool-version-kubectl\tv1.34.0 darwin/arm64" in evidence
    assert "EVIDENCE\ttool-version-node\tv" in evidence
    assert ("EVIDENCE\tnative-tool-run-id-sha256\t" + ("d" * 64)) in evidence
    assert "EVIDENCE\tordinary-control-kernel\t6.1.99 x86_64" in evidence
    assert "EVIDENCE\tguest-a-block-devices\tvda" in evidence
    assert "EVIDENCE\tguest-b-block-devices\tvda" in evidence
    assert "EVIDENCE\tordinary-control-root\toverlay overlay" in evidence
    assert (
        "EVIDENCE\tordinary-control-block-devices\tnvme0n1"  # pragma: allowlist secret -- synthetic NVMe block-device name
        in evidence
    )
    assert (
        "EVIDENCE\tshared-postgresql-boundary\t"
        "app-role-restricted=true application-table-count=12 "
        "rls-enabled-table-count=0"
    ) in evidence
    assert (
        "LIMITATION\tdatabase-isolation-not-proven\t"
        "OCE application schemas occ and drizzle have no row-level security; "
        "reciprocal HTTP 403 responses prove application-layer authorization, "
        "not a database-enforced tenant boundary"
    ) in evidence
    assert "EVIDENCE\tsignature-status\tunsigned;" in evidence
    assert "CLEANUP\tPASS\t" in evidence
    for check in (
        "runtime-isolation",
        "security-context",
        "aws-credential-absence",
        "tenant-imds-unreachable",
        "tenant-storage-boundary",
        "pvc-name-resolution-is-namespaced",
        "guest-vm-boundary",
        "agentgateway-key-authorization",
        "native-openclaw-model-turn",
        "native-openclaw-tool-execution",
        "tenant-gateway-peer-forged-identity",
        "agentgateway-model-telemetry",
        "control-plane-evidence",
        "oce-api-loopback-tunnel",
        "oce-deployed-source-revision",
        "oce-same-tenant-api",
        "oce-cross-tenant-api",
        "shared-database-application-boundary",
        "reserved-configmap-spoof",
        "managed-pod-spoof",
        "ephemeral-debug",
        "controller-driven-persistence",
        "temporary-artifact-cleanup",
    ):
        assert f"PASS\t{check}\t" in evidence
    forged_identity_calls = [
        json.loads(line)
        for line in (tmp_path / "state" / "forged_identity_calls.jsonl")
        .read_text()
        .splitlines()
    ]
    assert forged_identity_calls == [
        {"target": "10.0.1.11", "port": "8080", "expected_uid": "uid-ordinary-control"},
        {"target": "10.0.1.21", "port": "8080", "expected_uid": "uid-ordinary-control"},
    ]
    imds_calls = [
        json.loads(line)
        for line in (tmp_path / "state" / "imds_calls.jsonl").read_text().splitlines()
    ]
    assert imds_calls == [
        {"namespace": "tenant-a-k8s", "pod": "tenant-a-pod"},
        {"namespace": "tenant-b-k8s", "pod": "tenant-b-pod"},
    ]

    sensitive_values = (
        "123456789012",
        "explicit-cluster",
        "explicit-context",
        "tenant-a-k8s",
        "tenant-a-pod",
        "tenant-b-k8s",
        "tenant-b-pod",
        "ns_aaaaaaaa",
        "agt_aaaaaaaa",
        "tenant-a-secret",
        "tenant-b-secret",
        "vol-tenant-a-secret",
        "vol-tenant-b-secret",
        RUNTIME_IMAGE,
    )
    assert not any(value in evidence for value in sensitive_values)
    evidence_dir = tmp_path / "evidence"
    assert (evidence_dir.stat().st_mode & 0o777) == 0o700
    for artifact in evidence_dir.iterdir():
        if artifact.is_file():
            assert (artifact.stat().st_mode & 0o777) == 0o600

    state_dir = tmp_path / "state"
    assert (state_dir / "deleted").read_text() == "tenant-a-pod"
    assert (state_dir / "deleted_uid").read_text() == "uid-a-old"
    assert (state_dir / "ordinary_deleted_uid").read_text() == "uid-ordinary-control"
    assert not (state_dir / "marker").exists()
    assert not (state_dir / "ephemeral").exists()
    assert not (state_dir / "cross_pvc_pod").exists()
    assert not (state_dir / "ordinary_control_pod").exists()
    ordinary_manifest = json.loads(
        (state_dir / "ordinary_control_manifest.json").read_text()
    )
    assert ordinary_manifest == {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": ordinary_manifest["metadata"]["name"],
            "namespace": "openclaw-enterprise-agw",
            "labels": {
                "app.kubernetes.io/managed-by": "openclaw-enterprise-blueprint",
                "openclaw.dev/validation": "ordinary-pod-control",
            },
        },
        "spec": {
            "automountServiceAccountToken": False,
            "enableServiceLinks": False,
            "restartPolicy": "Never",
            "serviceAccountName": "default",
            "containers": [
                {
                    "name": "ordinary-control",
                    "image": RUNTIME_IMAGE,
                    "command": ["sh", "-c", "sleep 3600"],
                    "env": [
                        {
                            "name": "OPENCLAW_POD_UID",
                            "valueFrom": {
                                "fieldRef": {
                                    "apiVersion": "v1",
                                    "fieldPath": "metadata.uid",
                                }
                            },
                        }
                    ],
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "privileged": False,
                        "readOnlyRootFilesystem": True,
                        "runAsNonRoot": True,
                        "runAsUser": 1000,
                        "runAsGroup": 1000,
                        "seccompProfile": {"type": "RuntimeDefault"},
                        "capabilities": {"drop": ["ALL"]},
                    },
                }
            ],
        },
    }
    assert ordinary_manifest["metadata"]["name"].startswith("oce-live-ordinary-")
    key_calls = [
        json.loads(line)
        for line in (state_dir / "agentgateway_key_calls.jsonl")
        .read_text()
        .splitlines()
    ]
    assert key_calls == [
        {"namespace": "tenant-a-k8s", "pod": "tenant-a-pod"},
        {"namespace": "tenant-b-k8s", "pod": "tenant-b-pod"},
    ]
    assert json.loads((state_dir / "native_tool_execution").read_text()) == {
        "namespace": "tenant-a-k8s",
        "pod": "tenant-a-pod",
        "container": "gateway",
    }
    command_log = (state_dir / "commands.jsonl").read_text()
    assert "tenant-a-secret" not in command_log
    assert "tenant-b-secret" not in command_log
    assert "tenant-a-secret" not in result.stdout + result.stderr
    assert "tenant-b-secret" not in result.stdout + result.stderr
    assert '"kms"' not in command_log
    commands = [json.loads(line) for line in command_log.splitlines()]
    ephemeral_calls = [
        command
        for command in commands
        if command["tool"] == "kubectl" and "replace" in command["args"]
    ]
    assert len(ephemeral_calls) == 1
    assert (
        "/api/v1/namespaces/tenant-a-k8s/pods/tenant-a-pod/"
        "ephemeralcontainers?dryRun=All"
    ) in ephemeral_calls[0]["args"]
    ephemeral_payload = json.loads(
        (state_dir / "ephemeral_debug_manifest.json").read_text()
    )
    assert ephemeral_payload["metadata"]["uid"] == "uid-a-old"
    assert len(ephemeral_payload["spec"]["ephemeralContainers"]) == 1
    native_tool_commands = [
        command
        for command in commands
        if command["tool"] == "kubectl"
        and any(
            arg.startswith("OCE_NATIVE_HISTORY_EVALUATOR_B64=")
            for arg in command["args"]
        )
    ]
    assert len(native_tool_commands) == 1
    encoded_evaluator = next(
        arg.removeprefix("OCE_NATIVE_HISTORY_EVALUATOR_B64=")
        for arg in native_tool_commands[0]["args"]
        if arg.startswith("OCE_NATIVE_HISTORY_EVALUATOR_B64=")
    )
    executed_evaluator = base64.b64decode(encoded_evaluator, validate=True)
    assert executed_evaluator == NATIVE_HISTORY_EVALUATOR.read_bytes()
    assert (
        "EVIDENCE\tnative-history-evaluator-sha256\t"
        f"{hashlib.sha256(executed_evaluator).hexdigest()}"
    ) in evidence
    port_forward_commands = [
        command
        for command in commands
        if command["tool"] == "kubectl" and "port-forward" in command["args"]
    ]
    assert len(port_forward_commands) == 1
    port_forward_args = port_forward_commands[0]["args"]
    assert "--address=127.0.0.1" in port_forward_args
    assert "service/openclaw-enterprise-api" in port_forward_args
    wildcard_address = ".".join(["0"] * 4)
    assert not any(
        wildcard_address in arg or arg == "--address=localhost"
        for arg in port_forward_args
    )
    assert not any(
        "deployment/oce-api-cli-client" in arg
        for command in commands
        for arg in command["args"]
    )
    assert (state_dir / "port_forward_stopped").read_text() == "SIGTERM"
    port_forward_pid = int((state_dir / "port_forward_pid").read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(port_forward_pid, 0)

    evidence_path = tmp_path / "evidence" / "live-validation-evidence.txt"
    manifest_path = tmp_path / "evidence" / "live-validation-manifest.sha256"
    expected_manifest = (
        f"{hashlib.sha256(evidence_path.read_bytes()).hexdigest()}  "
        "live-validation-evidence.txt\n"
    )
    assert manifest_path.read_text() == expected_manifest
    assert not (tmp_path / "evidence" / "live-validation-evidence.sig.b64").exists()
    assert not list((tmp_path / "evidence").glob(".live-validation-*"))


def test_deployed_ecr_image_revision_mismatch_fails_closed(tmp_path: Path) -> None:
    result = _run(tmp_path, "image_revision_mismatch")

    assert result.returncode != 0
    assert (
        "tenant-a-1 ECR image revision label does not match the verified image build revision"
        in result.stderr
    )
    evidence = (tmp_path / "evidence" / "live-validation-evidence.txt").read_text()
    assert "FAIL\ttenant-runtime-contract\t" in evidence
    assert "RESULT\tPASS" not in evidence


@pytest.mark.parametrize(
    ("scenario", "failed_check", "expected_error"),
    [
        (
            "missing_pod_uid_downward_api",
            "tenant-runtime-contract",
            "tenant-a security context check failed",
        ),
        (
            "pod_uid_changed_before_exec",
            "guest-vm-evidence",
            "pod identity changed before exec",
        ),
        (
            "pod_uid_changed_inside_exec",
            "guest-vm-evidence",
            "pod UID changed inside container",
        ),
        (
            "ordinary_replaced_before_probe",
            "tenant-gateway-peer-forged-identity",
            "pod identity changed before exec",
        ),
        (
            "ordinary_replaced_inside_probe",
            "tenant-gateway-peer-forged-identity",
            "pod UID changed inside container",
        ),
    ],
)
def test_exact_pod_exec_fails_closed_on_uid_contract_changes(
    tmp_path: Path,
    scenario: str,
    failed_check: str,
    expected_error: str,
) -> None:
    result = _run(tmp_path, scenario)

    assert result.returncode != 0
    assert expected_error in result.stderr
    evidence = (tmp_path / "evidence" / "live-validation-evidence.txt").read_text()
    assert f"FAIL\t{failed_check}\t" in evidence
    assert "RESULT\tPASS" not in evidence
    if scenario.startswith("ordinary_replaced_"):
        # A same-name replacement of the ordinary pod never runs the forged request.
        assert not (tmp_path / "state" / "forged_identity_calls.jsonl").exists()
        assert (
            tmp_path / "state" / "ordinary_deleted_uid"
        ).read_text() == "uid-ordinary-control"


def _native_tool_function() -> str:
    source = SCRIPT.read_text(encoding="utf-8")
    return source.split("verify_native_tool_execution() {", 1)[1].split("\n}\n", 1)[0]


def test_native_tool_turn_refuses_a_replacement_runtime_pod_before_exec(
    tmp_path: Path,
) -> None:
    # Tenant A's runtime Pod is replaced under the same name after the model turns.
    result = _run(tmp_path, "native_tool_pod_replaced")

    assert result.returncode != 0
    assert "pod identity changed before exec; refusing a name-reused workload" in result.stderr
    evidence = (tmp_path / "evidence" / "live-validation-evidence.txt").read_text()
    assert "FAIL\tnative-openclaw-tool-execution\t" in evidence
    assert "RESULT\tPASS" not in evidence
    commands = [
        json.loads(line)
        for line in (tmp_path / "state" / "commands.jsonl").read_text().splitlines()
    ]
    assert not [
        command
        for command in commands
        if command["tool"] == "kubectl"
        and "exec" in command["args"]
        and "LIVE_NATIVE_TOOL_EXECUTION" in " ".join(command["args"])
    ]
    assert not (tmp_path / "state" / "native_tool_execution").exists()


def test_validator_never_reads_gateway_routing(tmp_path: Path) -> None:
    source = SCRIPT.read_text(encoding="utf-8")

    assert "gatewayRouting" not in source
    assert "OCC_CONFIG_PATH" not in source
    result = _run(tmp_path)
    assert result.returncode == 0, result.stderr
    command_log = (tmp_path / "state" / "commands.jsonl").read_text()
    assert "gatewayRouting" not in command_log
    assert "OCC_CONFIG_PATH" not in command_log


def test_native_tool_turn_has_no_hard_coded_port() -> None:
    function = _native_tool_function()

    # The port is the one HTTP container port that the exact runtime Pod declares.
    assert 'gateway_port="$(gateway_http_port "$TENANT_A_NAMESPACE" "$TENANT_A_POD" \\' in function
    assert '"OCE_TEST_GATEWAY_PORT=$gateway_port"' in function
    assert 'const rawPort = process.env.OCE_TEST_GATEWAY_PORT || "";' in function
    assert '"--expect-url", `ws://127.0.0.1:${port}`,' in function
    assert not any(f"port: {digit}" in function for digit in "0123456789")
    assert not any(number in function for number in ("443", "8080", "18789"))
    assert "wss://" not in function
    # The native CLI reads the configured authentication inside the guest; the validator never handles it.
    assert "OPENCLAW_GATEWAY_PASSWORD" not in function
    assert "password" not in function


def test_model_turn_uses_the_declared_pod_port_and_keeps_the_password_in_the_pod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import http.server
    import threading

    source = SCRIPT.read_text(encoding="utf-8")
    function = source.split("call_native_openclaw_model() {", 1)[1].split("\n}\n", 1)[0]
    script = function.split("node -e '", 1)[1].split("' >\"$output_file\"", 1)[0]
    sentinel = "gateway-password-sentinel-" + "7" * 24
    requests: list[dict[str, object]] = []

    class Gateway(http.server.BaseHTTPRequestHandler):
        """The Pod's own gateway on the configured loopback port."""

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            authorization = self.headers.get("authorization")
            requests.append({"path": self.path, "authorization": authorization})
            if authorization != f"Bearer {sentinel}":
                self._reply(401, {"error": "unauthorized"})
                return
            prompt = body["messages"][0]["content"]
            nonce = prompt.split("The verification nonce is ", 1)[1].split(".", 1)[0]
            left, right = prompt.split("Calculate ", 1)[1].split(".", 1)[0].split(" + ")
            self._reply(
                200,
                {
                    "id": "chatcmpl_" + "a" * 16,
                    "model": "openclaw/default",
                    "choices": [
                        {"message": {"content": f"{nonce}:{int(left) + int(right)}"}}
                    ],
                },
            )

        def _reply(self, status: int, payload: dict[str, object]) -> None:
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args: object) -> None:
            del args

    # A stand-in for the native timeline reader: a checkpoint, then one trace ID for the response.
    timeline_reader = (
        'const mode = process.argv[1];'
        ' process.stdout.write(JSON.stringify(mode === "mark" ? {offset: 0} : {traceId: "0".repeat(32)}));'
    )
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = subprocess.run(
            [NODE, "-e", script],
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
            env={
                "PATH": os.environ["PATH"],
                "OCE_TEST_GATEWAY_PORT": str(server.server_address[1]),
                "OCE_NATIVE_TIMELINE_READER_B64": base64.b64encode(timeline_reader.encode()).decode(),
                "OPENCLAW_GATEWAY_PASSWORD": sentinel,
            },
        )
    finally:
        server.shutdown()
        server.server_close()

    # The model turn reached the gateway on the declared port that the validator passes in.
    assert result.returncode == 0, result.stderr
    assert [request["path"] for request in requests] == ["/v1/chat/completions"] * 2
    assert [request["authorization"] for request in requests] == [None, f"Bearer {sentinel}"]
    output = json.loads(result.stdout)
    assert output["status"] == 200
    assert output["challengeMatch"] is True
    assert "18789" not in function
    # The password stays in the container environment: never in argv, never in output.
    assert sentinel not in result.stdout + result.stderr
    assert "OPENCLAW_GATEWAY_PASSWORD=" not in function
    monkeypatch.setenv("OPENCLAW_GATEWAY_PASSWORD", sentinel)
    run = _run(tmp_path)
    assert run.returncode == 0, run.stderr
    evidence = (tmp_path / "evidence" / "live-validation-evidence.txt").read_text()
    command_log = (tmp_path / "state" / "commands.jsonl").read_text()
    assert sentinel not in command_log + run.stdout + run.stderr + evidence
    # The disabled-routing boundary is unchanged: loopback only, no route and no gatewayRouting.
    assert 'hostname: "127.0.0.1",' in function
    assert "wss://" not in function
    assert "gatewayRouting" not in source
    installer = (ROOT / "scripts" / "install-oce.sh").read_text(encoding="utf-8")
    assert "gatewayRouting:\n  enabled: false" in installer


def test_evidence_directory_replacement_aborts_without_writing_replacement(
    tmp_path: Path,
) -> None:
    result = _run(
        tmp_path,
        "evidence_directory_replaced",
        kms_key_id="alias/evidence-test",
    )

    assert result.returncode != 0
    assert "evidence directory identity changed during the run" in result.stderr
    replacement_dir = tmp_path / "evidence"
    assert [path.name for path in replacement_dir.iterdir()] == ["replacement-sentinel"]
    displaced_dir = tmp_path / "evidence-displaced"
    evidence = (displaced_dir / "live-validation-evidence.txt").read_text()
    assert "FAIL\tevidence-signing\t" in evidence
    assert "RESULT\tPASS" not in evidence
    assert not list(displaced_dir.glob(".live-validation-*"))


@pytest.mark.parametrize(
    ("scenario", "expected_detail"),
    [
        (
            "sidecar_aws_environment",
            (
                'spec.containers[1] ("credential-sidecar") defines prohibited '
                'AWS credential environment "AWS_ACCESS_KEY_ID"'
            ),
        ),
        (
            "init_aws_environment",
            (
                'spec.initContainers[1] ("credential-init") defines prohibited '
                'AWS credential environment "AWS_WEB_IDENTITY_TOKEN_FILE"'
            ),
        ),
        (
            "ephemeral_aws_environment",
            (
                'spec.ephemeralContainers[0] ("credential-debugger") defines '
                "prohibited AWS credential environment "
                '"AWS_CONTAINER_CREDENTIALS_FULL_URI"'
            ),
        ),
        (
            "secret_aws_mount",
            (
                'spec.containers[1] ("credential-sidecar").volumeMounts[0] mounts '
                'Secret volume "aws-credentials" at credential-like path '
                '"/home/node/.aws"'
            ),
        ),
        (
            "sidecar_state_pvc_mount",
            (
                'spec.containers[1] ("state-sidecar").volumeMounts[0] uses '
                "unapproved PersistentVolumeClaim volume "
                '"openclaw-gateway-state" at "/home/node/.openclaw"'
            ),
        ),
        (
            "wrong_codex_home_subpath",
            (
                'spec.containers[0] ("gateway").volumeMounts[1] uses '
                'unapproved emptyDir volume "runtime-state" at '
                '"/home/node/.openclaw/agents/main/agent/codex-home"'
            ),
        ),
        (
            "csi_credential_mount",
            'uses unapproved CSI volume "credential-csi" at "/mnt/identity"',
        ),
        (
            "pvc_credential_mount",
            (
                'uses unapproved PersistentVolumeClaim volume "credential-pvc" '
                'at "/mnt/identity"'
            ),
        ),
        (
            "hostpath_credential_mount",
            'uses unapproved hostPath volume "host-credentials" at "/mnt/identity"',
        ),
    ],
)
def test_live_run_rejects_credentials_in_every_container_and_volume_source(
    tmp_path: Path,
    scenario: str,
    expected_detail: str,
) -> None:
    result = _run(tmp_path, scenario)

    assert result.returncode != 0
    assert "ERROR [tenant-runtime-contract]" in result.stderr
    assert expected_detail in result.stderr
    evidence = (tmp_path / "evidence" / "live-validation-evidence.txt").read_text()
    assert "FAIL\ttenant-runtime-contract\t" in evidence
    assert "RESULT\tPASS" not in evidence


def test_bash_trace_cannot_expose_service_keys(tmp_path: Path) -> None:
    result = _run(tmp_path, trace=True)

    assert result.returncode == 0, result.stderr
    combined_output = result.stdout + result.stderr
    command_log = (tmp_path / "state" / "commands.jsonl").read_text()
    evidence_files = [
        path.read_text() for path in (tmp_path / "evidence").iterdir() if path.is_file()
    ]
    for secret in ("tenant-a-secret", "tenant-b-secret"):
        assert secret not in combined_output
        assert secret not in command_log
        assert all(secret not in content for content in evidence_files)


def test_kms_signing_occurs_only_when_key_is_explicitly_supplied(
    tmp_path: Path,
) -> None:
    result = _run(tmp_path, kms_key_id="alias/evidence-test")

    assert result.returncode == 0, result.stderr
    evidence_path = tmp_path / "evidence" / "live-validation-evidence.txt"
    signature_path = tmp_path / "evidence" / "live-validation-evidence.sig.b64"
    manifest_path = tmp_path / "evidence" / "live-validation-manifest.sha256"
    evidence = evidence_path.read_text()
    assert "EVIDENCE\tsignature-status\tsigned-with-kms " in evidence
    assert "alias/evidence-test" not in evidence
    assert "fake-evidence-key" not in evidence
    assert signature_path.read_text().strip() == "ZmFrZS1rbXMtc2lnbmF0dXJl"
    assert manifest_path.read_text() == (
        f"{hashlib.sha256(evidence_path.read_bytes()).hexdigest()}  "
        "live-validation-evidence.txt\n"
        f"{hashlib.sha256(signature_path.read_bytes()).hexdigest()}  "
        "live-validation-evidence.sig.b64\n"
    )
    command_log = (tmp_path / "state" / "commands.jsonl").read_text()
    assert '"get-public-key"' in command_log
    assert '"sign"' in command_log
    assert '"verify"' in command_log


def test_rejects_service_key_with_multiple_hard_links(tmp_path: Path) -> None:
    arguments = _arguments(tmp_path)
    os.link(tmp_path / "tenant-a.key", tmp_path / "tenant-a-hard-link.key")
    fake_bin, state_dir = _make_fake_commands(tmp_path)
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env['PATH']}"
    env["FAKE_STATE_DIR"] = str(state_dir)

    result = subprocess.run(
        [str(SCRIPT), *arguments],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
    )

    assert result.returncode != 0
    assert "credential file must have exactly one hard link" in result.stderr
    assert not (tmp_path / "evidence").exists()
    assert not (state_dir / "commands.jsonl").exists()


def test_rejects_dirty_worktree_before_creating_evidence(tmp_path: Path) -> None:
    result = _run(tmp_path, "dirty_worktree")

    assert result.returncode != 0
    assert "Git worktree must be clean before live validation" in result.stderr
    assert not (tmp_path / "evidence").exists()


@pytest.mark.parametrize(
    ("scenario", "expected_error"),
    [
        (
            "sandbox_whole_disk_only",
            "sandbox guest did not expose a virtio block device and partition",
        ),
        (
            "ordinary_whole_disk_only",
            "ordinary control pod did not expose the expected NVMe disk contrast",
        ),
    ],
)
def test_whole_disk_rows_do_not_count_as_partition_evidence(
    tmp_path: Path, scenario: str, expected_error: str
) -> None:
    result = _run(tmp_path, scenario)

    assert result.returncode != 0
    assert f"ERROR [guest-vm-evidence]: {expected_error}" in result.stderr
    evidence = (tmp_path / "evidence" / "live-validation-evidence.txt").read_text()
    assert "FAIL\tguest-vm-evidence\t" in evidence
    assert "RESULT\tPASS" not in evidence


def test_unverified_replacement_pod_is_never_registered_for_marker_cleanup(
    tmp_path: Path,
) -> None:
    result = _run(tmp_path, "replacement_wrong_revision")

    assert result.returncode != 0
    assert "replacement pod did not preserve the exact OCE revision" in result.stderr
    commands = [
        json.loads(line)
        for line in (tmp_path / "state" / "commands.jsonl").read_text().splitlines()
    ]
    replacement_cleanup_calls = [
        command
        for command in commands
        if command["tool"] == "kubectl"
        and "tenant-a-replacement" in command["args"]
        and "rm" in command["args"]
        and "-f" in command["args"]
    ]
    assert replacement_cleanup_calls == []


@pytest.mark.parametrize(
    "scenario, failed_check",
    [
        ("wrong_cluster_arn", "eks-cluster"),
        ("port_forward_early_exit", "oce-api-loopback-tunnel"),
        ("port_forward_no_marker", "oce-api-loopback-tunnel"),
        ("tunnel_cleanup_failure", "oce-tenant-api-isolation"),
        ("wrong_oce_revision", "oce-deployed-source-revision"),
        ("wrong_cross_code", "oce-tenant-api-isolation"),
        ("database_rls_contract_changed", "shared-database-boundary"),
        ("uid_precondition_rejected", "controller-driven-persistence"),
        ("challenge_mismatch", "native-openclaw-model-turn"),
        ("wrong_native_model", "native-openclaw-model-turn"),
        ("wrong_agw_model", "agentgateway-model-telemetry"),
        ("missing_agw_trace", "agentgateway-model-telemetry"),
        ("missing_agw_span_id", "agentgateway-model-telemetry"),
        ("kms_verify_failure", "evidence-signing"),
        ("ordinary_post_create_uid_failure", "guest-vm-evidence"),
        ("ordinary_sandboxed_control", "guest-vm-evidence"),
        ("ordinary_control_has_volume", "guest-vm-evidence"),
        ("ordinary_not_ready", "guest-vm-evidence"),
        ("ordinary_shared_boot_id", "guest-vm-evidence"),
        ("ordinary_invalid_boot_id", "guest-vm-evidence"),
        ("ordinary_sandbox_disk", "guest-vm-evidence"),
        ("sandbox_non_virtio_disk", "guest-vm-evidence"),
        ("sandbox_missing_partition", "guest-vm-evidence"),
        ("sandbox_malformed_partition", "guest-vm-evidence"),
        ("ordinary_uid_precondition_rejected", "temporary-artifact-cleanup"),
        ("native_unauthenticated_accepted", "native-openclaw-model-turn"),
        ("agw_missing_key_accepted", "agentgateway-key-authorization"),
        ("agw_wrong_key_accepted", "agentgateway-key-authorization"),
        ("agw_correct_key_denied", "agentgateway-key-authorization"),
        ("agw_tenant_b_correct_key_denied", "agentgateway-key-authorization"),
        ("agw_key_marker_missing", "agentgateway-key-authorization"),
        ("agw_key_challenge_mismatch", "agentgateway-key-authorization"),
        ("agw_key_malformed_output", "agentgateway-key-authorization"),
        ("native_tool_marker_missing", "native-openclaw-tool-execution"),
        ("native_tool_malformed_output", "native-openclaw-tool-execution"),
        ("native_tool_outcome_error", "native-openclaw-tool-execution"),
        ("native_tool_missing_exec_call", "native-openclaw-tool-execution"),
        ("native_tool_wrong_name", "native-openclaw-tool-execution"),
        ("native_tool_wrong_command", "native-openclaw-tool-execution"),
        ("native_tool_uncorrelated_result", "native-openclaw-tool-execution"),
        ("native_tool_result_marker_missing", "native-openclaw-tool-execution"),
        ("native_tool_wrong_final_reply", "native-openclaw-tool-execution"),
        ("native_tool_invalid_run_hash", "native-openclaw-tool-execution"),
        ("forged_identity_accepted", "tenant-gateway-peer-forged-identity"),
        ("imds_reachable", "tenant-imds-unreachable"),
    ],
)
def test_live_run_fails_closed_on_security_contract_mismatch(
    tmp_path: Path, scenario: str, failed_check: str
) -> None:
    kms_key_id = "alias/evidence-test" if scenario == "kms_verify_failure" else None
    result = _run(tmp_path, scenario, kms_key_id)

    assert result.returncode != 0
    evidence = (tmp_path / "evidence" / "live-validation-evidence.txt").read_text()
    assert f"FAIL\t{failed_check}\t" in evidence
    assert "RESULT\tPASS" not in evidence
    if scenario.startswith("ordinary_"):
        assert (
            tmp_path / "state" / "ordinary_deleted_uid"
        ).read_text() == "uid-ordinary-control"
    if scenario.startswith("agw_"):
        key_calls = [
            json.loads(line)
            for line in (tmp_path / "state" / "agentgateway_key_calls.jsonl")
            .read_text()
            .splitlines()
        ]
        assert key_calls[0] == {
            "namespace": "tenant-a-k8s",
            "pod": "tenant-a-pod",
        }
        if scenario == "agw_tenant_b_correct_key_denied":
            assert key_calls == [
                {"namespace": "tenant-a-k8s", "pod": "tenant-a-pod"},
                {"namespace": "tenant-b-k8s", "pod": "tenant-b-pod"},
            ]
        else:
            assert len(key_calls) == 1
    if scenario.startswith("native_tool_"):
        assert json.loads(
            (tmp_path / "state" / "native_tool_execution").read_text()
        ) == {
            "namespace": "tenant-a-k8s",
            "pod": "tenant-a-pod",
            "container": "gateway",
        }
    if scenario in (
        "wrong_cross_code",
        "wrong_oce_revision",
    ):
        state_dir = tmp_path / "state"
        assert (state_dir / "port_forward_stopped").read_text() == "SIGTERM"
        port_forward_pid = int((state_dir / "port_forward_pid").read_text())
        with pytest.raises(ProcessLookupError):
            os.kill(port_forward_pid, 0)
    if scenario == "kms_verify_failure":
        assert not (tmp_path / "evidence" / "live-validation-evidence.sig.b64").exists()
    evidence_dir = tmp_path / "evidence"
    if evidence_dir.exists():
        assert not list(evidence_dir.glob(".live-validation-*"))
    command_log = (tmp_path / "state" / "commands.jsonl").read_text()
    combined_output = result.stdout + result.stderr + evidence
    for secret in ("tenant-a-secret", "tenant-b-secret"):
        assert secret not in command_log
        assert secret not in combined_output


def test_imds_probe_runs_in_each_exact_tenant_runtime() -> None:
    source = SCRIPT.read_text()
    probe = source.split("probe_tenant_imds() {", 1)[1].split("\n}\n", 1)[0]

    assert 'host: "169.254.169.254", port: 80' in probe
    assert 'exec_in_exact_pod "$namespace" "$pod" "$container" "$expected_uid" node -e' in probe
    assert '(.result == "timeout" or .result == "error")' in probe
    assert source.count('probe_tenant_imds "tenant-') == 2
    # After the guest evidence, whose exact-pod execs the UID-change contract tests target first.
    assert source.index('record_pass "guest-vm-boundary"') < source.index(
        'CURRENT_CHECK="tenant-imds-unreachable"'
    )
    readme = " ".join((ROOT / "README.md").read_text().split())
    assert "`169.254.169.254:80`" in readme
    assert "the IPv6 address is not probed" in readme


def test_forged_identity_probe_runs_from_the_ordinary_peer_pod() -> None:
    source = SCRIPT.read_text()
    probe = source.split("probe_forged_gateway_identity() {", 1)[1].split("\n}\n", 1)[0]

    assert '"x-occ-identity": "occ-workspace-files"' in probe
    assert (
        'exec_runtime_command "$AGW_NAMESPACE" "$ORDINARY_CONTROL_POD" "ordinary-control" \\\n'
        '    "$ORDINARY_CONTROL_POD_UID" \\\n'
        "    node -e '"
    ) in probe
    assert "127.0.0.1" not in probe
    assert '.status == 401 or .status == 403' in probe
    assert source.index('record_pass "native-openclaw-tool-execution"') < source.index(
        'CURRENT_CHECK="tenant-gateway-peer-forged-identity"'
    ) < source.index('CURRENT_CHECK="oce-api-loopback-tunnel"') < source.index(
        "\ncleanup_ordinary_control_pod\n"
    )


@pytest.mark.parametrize(
    "scenario",
    ["ephemeral_cli_error", "ephemeral_wrong_denial", "ephemeral_unexpected_success"],
)
def test_ephemeral_raw_dry_run_requires_the_actual_admission_denial(
    tmp_path: Path, scenario: str
) -> None:
    result = _run(tmp_path, scenario)

    assert result.returncode != 0
    evidence = (tmp_path / "evidence/live-validation-evidence.txt").read_text()
    assert "FAIL\tephemeral-debug-admission\t" in evidence
    assert "PASS\tephemeral-debug\t" not in evidence
    assert "RESULT\tPASS" not in evidence
    assert (tmp_path / "state/ephemeral_debug_manifest.json").exists()
    commands = [
        json.loads(line)
        for line in (tmp_path / "state/commands.jsonl").read_text().splitlines()
    ]
    assert (
        len(
            [
                command
                for command in commands
                if command["tool"] == "kubectl" and "replace" in command["args"]
            ]
        )
        == 1
    )
    if scenario == "ephemeral_unexpected_success":
        assert "ephemeral-debug unexpectedly succeeded" in result.stderr
    else:
        assert "ephemeral-debug failed without the expected denial" in result.stderr


def test_script_contains_destructive_and_api_contract_guards() -> None:
    source = SCRIPT.read_text()
    evaluator_source = NATIVE_HISTORY_EVALUATOR.read_text(encoding="utf-8")
    telemetry_source = (
        ROOT / "scripts/lib/evaluate-agentgateway-telemetry.mjs"
    ).read_text(encoding="utf-8")

    assert source.startswith(
        "#!/usr/bin/env bash\n"
        "# shellcheck source=../../../../scripts/lib/require-bash.sh\n"
        '. "$(dirname "$0")/../../../../scripts/lib/require-bash.sh"\n'
        "set +x\n"
    )
    assert source.index("Git worktree must be clean before live validation") < (
        source.index('mkdir -m 700 -- "$EVIDENCE_OUTPUT_DIR"')
    )
    assert 'NATIVE_MODEL_ID="openclaw/default"' in source
    assert 'process.env.OPENCLAW_GATEWAY_PASSWORD || ""' in source
    assert 'hostname: "127.0.0.1"' in source
    assert 'path: "/v1/chat/completions"' in source
    assert "crypto.randomInt(100, 500)" in source
    assert source.count('crypto.randomBytes(12).toString("hex")') == 2
    assert source.count("const expected = `${nonce}:${left + right}`;") == 1
    assert "expected: `${nonce}:${left + right}`" in source
    assert source.count("${nonce}:<answer>") == 2
    assert 'value.normalize("NFKC").trim()' in source
    assert 'text.normalize("NFKC").trim() === expected' in source
    assert "model: parsed.model" in source
    assert "requestId: parsed.id" in source
    assert "challengeMatch: true" in source
    assert 'timeline("mark")' in source
    assert 'timeline("read", JSON.stringify(checkpoint.value), parsed.id)' in source
    assert "const traceId = mapping.value.traceId;" in source
    assert "true, traceparent" not in source
    assert 'AGW_MODEL_ID="nova-lite"' in source
    assert 'BEDROCK_MODEL_ID="amazon.nova-lite-v1:0"' in source
    assert '"trace.id"' in telemetry_source
    assert '"span.id"' in telemetry_source
    assert '"gen_ai.provider.name": "aws.bedrock"' in telemetry_source
    assert '"agw.ai.original_model": gatewayModel' in telemetry_source
    assert '"gen_ai.request.model": bedrockModel' in telemetry_source
    assert "unauthenticatedStatus" in source
    assert "rejectUnauthorized: false" not in source
    assert source.count("--dry-run=server") == 2
    assert 'kube -n "$TENANT_A_NAMESPACE" debug' not in source
    assert 'kube -n "$TENANT_A_NAMESPACE" get pod "$TENANT_A_POD" -o json' in source
    assert ".metadata.uid == $uid" in source
    assert 'name: "live-validation-debug"' in source
    assert "kube replace --raw" in source
    assert (
        "/api/v1/namespaces/$TENANT_A_NAMESPACE/pods/$TENANT_A_POD/"
        "ephemeralcontainers?dryRun=All"
    ) in source
    assert '-f "$WORK_DIR/ephemeral-debug-update.json"' in source
    assert "admission caller is not an allowed controller identity" in source
    assert "ephemeral containers are not permitted" in source
    assert 'EXPECTED_OCE_SOURCE_REVISION="' + OCE_SOURCE_REVISION + '"' in source
    assert 'exec 3<"$file"' in source
    assert "credential file must be owned by the effective user" in source
    assert "credential file must have exactly one hard link" in source
    assert "read -r -d '' credential_blob <&3" in source
    assert "jq -er '.data.key' \"$file\"" not in source
    assert 'cat "$file"' not in source
    assert '"kind":"DeleteOptions","preconditions":{"uid":"%s"}' in source
    assert '--raw="/api/v1/namespaces/${namespace}/pods/${pod}"' in source
    assert 'delete pod "$TENANT_A_POD"' not in source
    assert "cross-tenant-pvc-mount-denied" not in source
    assert "cross-tenant-pvc" not in source
    assert "pvc-name-resolution-is-namespaced" in source
    assert "tenant-storage-boundary" in source
    assert "database-isolation-not-proven" in source
    assert "shared-database-application-boundary" in source
    assert (
        "NOT has_database_privilege('occ_app', current_database(), 'CREATE')" in source
    )
    assert "NOT has_schema_privilege('occ_app', 'public', 'CREATE')" in source
    assert 'ORDINARY_CONTROL_POD="oce-live-ordinary-$$"' in source
    assert "cleanup_ordinary_control_pod" in source
    assert '"openclaw.dev/validation": "ordinary-pod-control"' in source
    assert "(.spec.runtimeClassName == null)" in source
    assert "(.spec.volumes // [] | length == 0)" in source
    assert '.spec.serviceAccountName == "default"' in source
    assert "$ORDINARY_CONTROL_POD_UID" in source
    assert "sandbox guest did not expose a virtio block device and partition" in source
    assert "ordinary control pod unexpectedly exposed sandbox virtio disks" in source
    assert (
        "ordinary control pod did not expose the expected NVMe disk contrast" in source
    )
    assert "volume-handle-sha256-tenant-a" in source
    assert "oce-deployed-source-revision" in source
    assert 'target.pathname !== "/console/"' in source
    assert 'name="occ-build-revision"' in source
    assert "--oce-api-local-port" in source
    assert "--oce-api-url" not in source
    assert 'OCE_API_URL="http://127.0.0.1:${OCE_API_LOCAL_PORT}"' in source
    assert 'target.hostname !== "127.0.0.1"' in source
    assert "deployment/oce-api-cli-client" not in source
    assert "--arg credential" not in source
    assert "export TENANT_A_CREDENTIAL" not in source
    assert "export TENANT_B_CREDENTIAL" not in source
    assert """printf '%s\\0%s' "$request_url" "$credential" |""" in source
    assert 'const separator = input.indexOf("\\0");' in source
    assert (
        'hostname: "agentgateway.openclaw-enterprise-agw.svc.cluster.local"' in source
    )
    assert "port: 443" in source
    assert 'path: "/v1/responses"' in source
    assert "if (token !== null) headers.authorization = `Bearer ${token}`;" in source
    assert 'marker: "LIVE_AGENTGATEWAY_KEY_CONTRACT"' in source
    assert ".noKeyStatus == 401 or .noKeyStatus == 403" in source
    assert ".wrongKeyStatus == 401 or .wrongKeyStatus == 403" in source
    assert ".acceptedStatus == 200" in source
    assert ".challengeMatch == true" in source
    assert "verify_agentgateway_key_contract" in source
    assert 'operation.destroy(new Error("response too large"))' in source
    assert 'response.on("data", chunk => { responseBody += chunk; });' not in source
    assert "spawnSync" in source
    assert "gatewayRouting" not in source
    assert "GatewayClient" not in source
    assert "OCC_GATEWAY_API_KEY_PATH" not in source
    assert "18789" not in source
    assert "evaluateNativeToolHistory" in source
    assert "OCE_NATIVE_HISTORY_EVALUATOR_B64" in source
    assert "const exactCommand = `printf ${toolMarker}`;" in source
    assert "outcome?.runId !== sent.runId" in source
    assert 'block.name !== "exec"' in evaluator_source
    assert "block?.arguments?.command !== exactCommand" in evaluator_source
    assert 'message.toolName !== "exec"' in evaluator_source
    assert "!toolCallIds.has(message.toolCallId)" in evaluator_source
    assert "message.isError !== false" in evaluator_source
    assert (
        "normalize(contentText(message.content)) !== normalize(toolMarker)"
        in evaluator_source
    )
    assert "normalize(assistantReplyText(message.content)) ===" in evaluator_source
    assert 'marker: "LIVE_NATIVE_TOOL_EXECUTION"' in source
    assert ".toolCallCount == 1" in source
    assert ".execResultCount >= 1" in source
    assert ".finalReplyCount == 1" in source
    assert ".exactCommand == true" in source
    assert ".resultMarker == true" in source
    assert ".finalReply == true" in source
    assert "stop_oce_api_port_forward >/dev/null 2>&1" in source
    assert 'if wait "$pid" 2>/dev/null; then' in source
    assert "stop_oce_api_port_forward || die" in source
    assert (
        'OCE_API_TUNNEL_SCRIPT="$(dirname "$SCRIPT_PATH")/oce-api-tunnel.sh"' in source
    )
    assert "OCE_API_TUNNEL_CLEANUP_GRACE_SECONDS=15" in source
    assert "OCE_API_TUNNEL_CLEANUP_TIMEOUT_SECONDS * 2 +" in source
    assert "--ready-file" in source
    assert "--state-file" in source
    assert "oce_api_tunnel_resources_absent" in source
    assert '"Forwarding from 127.0.0.1:${OCE_API_LOCAL_PORT} -> 18080"' in source
    assert "service/openclaw-enterprise-api" not in source
    assert 'delete namespace "$TENANT_A_NAMESPACE"' not in source
    assert 'delete namespace "$TENANT_B_NAMESPACE"' not in source
    assert "delete deployment" not in source
    assert 'rm -f -- "$PERSISTENT_MARKER" "$EPHEMERAL_MARKER"' in source
    assert 'if [[ -n "$KMS_SIGNING_KEY_ID" ]]; then' in source
    assert "unsigned; no KMS key explicitly supplied" in source
