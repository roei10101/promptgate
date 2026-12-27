#!/bin/sh
# Deploys the manifests to the current kubectl context, a throwaway cluster
# such as kind, and checks them from inside the cluster. The nodes need the
# promptgate image given as the first argument and busybox:1.37.
set -eu

image=${1:?usage: smoke-test.sh IMAGE}
dir=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() {
	echo "FAIL: $*" >&2
	kubectl -n promptgate get pods -o wide >&2
	kubectl -n promptgate logs -l app.kubernetes.io/name=promptgate --tail=20 >&2
	exit 1
}

docker run --rm "$image" new-key smoke >"$work/client-keys.txt" 2>"$work/new-key.log"
key=$(grep -o 'pgk_[A-Za-z0-9_-]*' "$work/new-key.log")
echo "not-a-real-key" >"$work/upstream-key.txt"

kubectl apply -f "$dir/namespace.yaml"
kubectl -n promptgate create secret generic promptgate-keys \
	--from-file="$work/client-keys.txt" --from-file="$work/upstream-key.txt"
kubectl kustomize "$dir" | sed "s|image: promptgate:latest|image: $image|" | kubectl apply -f -
kubectl -n promptgate rollout status deployment/promptgate --timeout=90s || fail "the rollout did not finish"

# One client in a namespace the NetworkPolicy lets in, one outside it.
kubectl create namespace smoke-client
kubectl label namespace smoke-client promptgate-client=true
for ns in smoke-client default; do
	kubectl -n "$ns" run client --image=busybox:1.37 --image-pull-policy=IfNotPresent -- sleep 600
	kubectl -n "$ns" wait --for=condition=Ready pod/client --timeout=60s
done

# request NAMESPACE PATH [WGET OPTION...] prints the response status, or
# nothing when there was no response.
request() {
	ns=$1 path=$2
	shift 2
	kubectl -n "$ns" exec client -- \
		wget -S -T 5 -O /dev/null "$@" "http://promptgate.promptgate$path" 2>&1 |
		sed -n 's|^ *HTTP/1.1 \([0-9]*\).*|\1|p'
}

expect() {
	name=$1 want=$2
	shift 2
	got=$(request "$@")
	[ "$got" = "$want" ] || fail "$name: got '$got', want '$want'"
	echo "ok: $name"
}

# Put together here so the repository holds nothing that looks like a key.
pem=$(printf -- '-----BEGIN %s KEY-----\\nMIIEpAIBAAKCAQEA\\n-----END %s KEY-----' "RSA PRIVATE" "RSA PRIVATE")

expect "healthy through the Service" 200 smoke-client /healthz
expect "a request without a client key is refused" 401 smoke-client /v1/models
expect "a private key is blocked" 403 smoke-client /v1/chat/completions \
	--header "Authorization: Bearer $key" --header "Content-Type: application/json" \
	--post-data "{\"messages\": [{\"role\": \"user\", \"content\": \"$pem\"}]}"

# Policies reach the nodes with a short delay, so allow for a few attempts.
attempts=10
while [ -n "$(request default /healthz)" ]; do
	attempts=$((attempts - 1))
	[ "$attempts" -gt 0 ] || fail "a namespace without the label can connect"
	sleep 1
done
echo "ok: other namespaces cannot connect"
