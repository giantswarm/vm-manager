#!/usr/bin/env bash
# fetch.sh <registry>/<repository>:<tag>@sha256:<digest> <out-dir>: the OVMF
# firmware every VM boots with (firmware/README.md), a release of the Giant
# Swarm EDK2 line (https://github.com/giantswarm/edk2, FORK.md "Publishing")
# pinned by tag and digest (EDK2_OVMF_IMAGE in the Dockerfile): an OCI
# artifact of type application/vnd.giantswarm.edk2.ovmf.v1 whose two layers
# are OVMF_CODE.fd and OVMF_VARS.fd. The manifest must hash to the digest and
# name the tag as its version, each layer must hash to the digest the
# manifest lists. Writes OVMF_CODE.fd, OVMF_VARS.fd and firmware.json, the
# manifest get_host and the golden values name the build by. Runs in the
# Dockerfile's firmware stage and for `make firmware`; needs curl, jq and
# sha256sum.
set -euo pipefail

ref="${1:?<registry>/<repository>:<tag>@sha256:<digest>}" out="${2:?out dir}"
artifact_type=application/vnd.giantswarm.edk2.ovmf.v1
fail() { echo "firmware/fetch.sh: $*" >&2; exit 1; }

[[ "$ref" =~ ^([^/]+)/([^:@]+):([^@]+)@(sha256:[0-9a-f]{64})$ ]] || fail "$ref is not <registry>/<repository>:<tag>@sha256:<digest>"
registry="${BASH_REMATCH[1]}" repository="${BASH_REMATCH[2]}" tag="${BASH_REMATCH[3]}" digest="${BASH_REMATCH[4]}"

# Anonymous pull: the registry's bearer challenge names the token endpoint.
token=""
challenge="$(curl -fsS -o /dev/null -D - "https://$registry/v2/" 2>/dev/null | tr -d '\r' | sed -n 's/^[Ww][Ww][Ww]-[Aa]uthenticate: *Bearer *//p')" || true
if [[ -n "$challenge" ]]; then
	realm="$(sed -n 's/.*realm="\([^"]*\)".*/\1/p' <<<"$challenge")"
	service="$(sed -n 's/.*service="\([^"]*\)".*/\1/p' <<<"$challenge")"
	token="$(curl -fsSL --retry 3 -G "$realm" --data-urlencode "service=$service" \
		--data-urlencode "scope=repository:$repository:pull" | jq -r '.token // .access_token')" \
		|| fail "no pull token for $repository from $realm"
fi

# get <path> <out> [accept]: one registry API download.
get() {
	local hdr=()
	[[ -n "$token" ]] && hdr+=(-H "Authorization: Bearer $token")
	[[ -n "${3:-}" ]] && hdr+=(-H "Accept: $3")
	curl -fsSL --retry 3 "${hdr[@]}" -o "$2" "https://$registry/v2/$repository/$1"
}

# verified <file> <sha256:hex>: the file hashes to the digest.
verified() { echo "${2#sha256:}  $1" | sha256sum --quiet -c 2>/dev/null; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
manifest="$work/manifest.json"
get "manifests/$digest" "$manifest" application/vnd.oci.image.manifest.v1+json || fail "cannot download the manifest of $ref"
verified "$manifest" "$digest" || fail "the manifest of $ref does not hash to $digest"
[[ "$(jq -r .artifactType "$manifest")" == "$artifact_type" ]] || fail "$ref is not a $artifact_type artifact"
version="$(jq -r '.annotations["org.opencontainers.image.version"] // empty' "$manifest")"
[[ "$version" == "$tag" ]] || fail "$ref: the manifest at $digest is version '$version', not $tag; a bump needs the tag's digest"
revision="$(jq -r '.annotations["org.opencontainers.image.revision"] // empty' "$manifest")"
[[ "$revision" =~ ^[0-9a-f]{40}$ ]] || fail "$ref: the manifest names no source revision"

mkdir -p "$out"
for file in OVMF_CODE.fd OVMF_VARS.fd; do
	layer="$(jq -r --arg f "$file" '[.layers[] | select(.annotations["org.opencontainers.image.title"] == $f)] | if length == 1 then .[0].digest else empty end' "$manifest")"
	[[ "$layer" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "$ref: no single layer titled $file"
	get "blobs/$layer" "$work/$file" || fail "cannot download $file ($layer) of $ref"
	verified "$work/$file" "$layer" || fail "$file of $ref does not hash to $layer"
	mv "$work/$file" "$out/$file"
done
jq -n --arg artifact "$ref" --arg version "$version" --arg revision "$revision" \
	--arg upstream "$(jq -r '.annotations["io.giantswarm.upstream.version"] // ""' "$manifest")" \
	--arg build "$(jq -r '.annotations["io.giantswarm.edk2.build"] // ""' "$manifest")" \
	'{source: "https://github.com/giantswarm/edk2", artifact: $artifact, version: $version, revision: $revision, upstream: $upstream, build: $build}' \
	>"$out/firmware.json"
(cd "$out" && sha256sum OVMF_CODE.fd OVMF_VARS.fd)
