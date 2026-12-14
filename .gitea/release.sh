#!/usr/bin/env bash
set -euo pipefail

mode=$1
version=$2
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo 'Invalid DMM version' >&2
  exit 1
fi

tag="v1.3.0-game-v$version"
assets=("imys_dmm_${version}.apk" "imys_dmm_${version}_no_vpn.apk")
api="$GITHUB_SERVER_URL/api/v1/repos/$GITHUB_REPOSITORY/releases"
auth="Authorization: token ${GITEA_TOKEN:?}"
release=$(mktemp)
trap 'rm -f "$release"' EXIT

status=$(curl -sS --retry 3 -H "$auth" -o "$release" -w '%{http_code}' "$api/tags/$tag")
case "$status" in
  200) jq -e '.id and (.assets | type == "array")' "$release" > /dev/null ;;
  404) echo '{"assets":[]}' > "$release" ;;
  *) echo "Gitea release lookup failed (HTTP $status)" >&2; exit 1 ;;
esac

missing=()
for asset in "${assets[@]}"; do
  if ! jq -e --arg name "$asset" 'any(.assets[]; .name == $name and .size > 0)' "$release" > /dev/null; then
    missing+=("$asset")
  fi
done

if [[ "$mode" == check ]]; then
  if (( ${#missing[@]} == 0 )); then
    echo "$tag already contains both APKs"
    echo 'complete=true' >> "$GITHUB_OUTPUT"
  else
    echo "$tag needs ${missing[*]}"
    echo 'complete=false' >> "$GITHUB_OUTPUT"
  fi
  exit 0
fi

[[ "$mode" == publish ]]
for asset in "${assets[@]}"; do
  test -s "dist/$asset"
done

# Reuse a partial release if an earlier upload was interrupted.
if [[ "$status" == 404 ]]; then
  body=$(jq -n --arg tag "$tag" --arg sha "$(git -C normal rev-parse HEAD)" \
    '{tag_name: $tag, name: $tag, target_commitish: $sha}')
  curl -fsS -H "$auth" -H 'Content-Type: application/json' -d "$body" "$api" -o "$release"
fi

id=$(jq -er '.id' "$release")
for asset in "${missing[@]}"; do
  echo "Uploading $asset to $tag"
  curl -fsS -H "$auth" -F "attachment=@dist/$asset;type=application/vnd.android.package-archive" \
    "$api/$id/assets" | jq -e --arg name "$asset" --argjson size "$(stat -c %s "dist/$asset")" \
      '.name == $name and .size == $size'
done
