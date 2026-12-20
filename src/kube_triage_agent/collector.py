from kubernetes import client, config

config.load_kube_config()  # Reads ~/.kube/config and uses your active context (kind-local)
v1 = client.CoreV1Api()

for pod in v1.list_namespaced_pod(namespace="triage-lab").items:
    print(f"Pod: {pod.metadata.name}, Phase: {pod.status.phase}")
