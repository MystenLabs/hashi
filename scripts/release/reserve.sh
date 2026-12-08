#!/usr/bin/env bash
# Reserve one immutable release tag for a GitHub workflow run.
set -Eeuo pipefail

fail() {
  printf 'reserve: %s\n' "$*" >&2
  exit 1
}
trap 'printf "reserve: command failed at line %s\n" "$LINENO" >&2' ERR

network=''
ref=''
run_id=''
while (($#)); do
  case "$1" in
    --network | --ref | --run-id)
      (($# >= 2)) || fail "missing value for $1"
      option=$1
      value=$2
      shift 2
      ;;
    --network=* | --ref=* | --run-id=*)
      option=${1%%=*}
      value=${1#*=}
      shift
      ;;
    -h | --help)
      printf 'Usage: %s --network testnet|mainnet [--ref REF] --run-id ID\n' "$0"
      exit 0
      ;;
    *) fail "unknown argument: $1" ;;
  esac
  case "$option" in
    --network) network=$value ;;
    --ref) ref=$value ;;
    --run-id) run_id=$value ;;
  esac
done
[[ $network == testnet || $network == mainnet ]] || fail 'network must be testnet or mainnet'
[[ -n $run_id ]] || fail 'workflow run ID must not be empty'
# A mainnet release promotes one testnet release: same version, same commit.
if [[ $network == mainnet ]]; then
  [[ $ref =~ ^testnet-(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
    fail 'a mainnet release needs --ref testnet-X.Y, the testnet release it promotes'
fi

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

# NUL delimiters preserve annotated messages, including embedded newlines.
# Lightweight numbered tags count as taken versions but cannot own a workflow run.
# shellcheck disable=SC2016
parse_records='
  ($records | if . == "" then [""] else split("\u0000") end) as $fields
  | if (($fields | length) - 1) % 5 != 0
       or ($fields[-1] | test("\\A\\s*\\z") | not)
    then error("invalid release tag records") else . end
  | reduce range(0; ($fields | length) - 1; 5) as $offset
      ({versions: [], by_run: {}};
       ($fields[$offset] | sub("\\A\\n*"; "")) as $name
       | if ($name | test("\\A" + $network + "-(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\z") | not)
         then .
         else .versions += [$name | ltrimstr($network + "-")]
         | if $fields[$offset + 1] != "tag" then .
           else $fields[$offset + 4] as $message
           | (try {metadata: ($message | fromjson)} catch {}) as $parsed
           | if ($parsed | has("metadata") | not) then
               if ($message | contains("hashi_release"))
               then error("malformed Hashi reservation metadata on " + $name)
               else . end
             elif ($parsed.metadata | type) != "object" then .
             elif ($parsed.metadata | has("hashi_release") | not) then .
             else $parsed.metadata as $metadata
             | if $metadata.hashi_release != $network
                  or ($metadata.workflow_run_id | type) != "string"
                  or $metadata.workflow_run_id == ""
                  or ($metadata.source_sha | type) != "string"
                  or ($metadata.source_sha | tostring | test("\\A(?:[0-9a-f]{40}|[0-9a-f]{64})\\z") | not)
                  or $fields[$offset + 2] != "commit"
                  or $fields[$offset + 3] != $metadata.source_sha
               then error("invalid Hashi reservation metadata or target on " + $name)
               elif (.by_run | has($metadata.workflow_run_id))
               then error("multiple Hashi reservations for workflow run " + $metadata.workflow_run_id)
               else .by_run[$metadata.workflow_run_id] = {
                 release_tag: $name,
                 sha: $metadata.source_sha
               } end
             end
           end
         end)
'

# Print one network's numbered release tags as {versions, by_run}.
reservations() {
  # Only fetched remote refs establish durability. A failed push must not leave
  # a local tag that a retry could mistake for a successful reservation. A
  # wildcard fetch fails on an empty remote, so check absence explicitly first.
  git ls-remote --refs origin "refs/tags/$1-*" >"$tmp/remote"
  : >"$tmp/records"
  if [[ -s $tmp/remote ]]; then
    git fetch --depth=1 --no-tags --prune origin \
      "+refs/tags/$1-*:refs/hashi-release-reservations/$1-*" >&2
    git for-each-ref \
      '--format=%(refname:strip=2)%00%(objecttype)%00%(*objecttype)%00%(*objectname)%00%(contents)%00' \
      "refs/hashi-release-reservations/$1-*" >"$tmp/records"
  fi
  jq -n --arg network "$1" --rawfile records "$tmp/records" "$parse_records"
}
reservations "$network" >"$tmp/reservations"

# Consult durable ownership before resolving the source: main may have moved
# since the original allocation, and a retry must retain its original commit.
reservation=$(jq -c --arg run_id "$run_id" '.by_run[$run_id]' "$tmp/reservations")
if [[ $reservation != null ]]; then
  jq -c --arg run_id "$run_id" '.by_run[$run_id] | {sha, release_tag}' "$tmp/reservations"
  exit 0
fi

if [[ $network == mainnet ]]; then
  reservations testnet >"$tmp/testnet"
  sha=$(jq -r --arg tag "$ref" \
    '[.by_run[] | select(.release_tag == $tag)][0].sha // empty' "$tmp/testnet")
  [[ -n $sha ]] || fail "$ref is not a reserved testnet release"
  version=${ref#testnet-}
  reserved=$(jq --arg version "$version" 'any(.versions[]; . == $version)' "$tmp/reservations")
  [[ $reserved == false ]] || fail "mainnet-$version is already reserved by another workflow run"
else
  ref=${ref:-main}
  # Accept a ref, not an option, refspec, revision expression, or wildcard.
  [[ $ref != -* && $ref != +* && $ref != @ ]] || fail 'invalid source ref'
  git check-ref-format --allow-onelevel "$ref"
  git fetch --depth=1 --no-tags origin "$ref" >&2
  sha=$(git rev-parse --verify 'FETCH_HEAD^{commit}')
  [[ $sha =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || fail 'source ref did not resolve to a commit SHA'

  # The release version is committed in the source, so every build of this
  # commit reports the same release.
  cargo_version=$(git show "$sha:crates/hashi/Cargo.toml" |
    python3 -c 'import sys, tomllib; print(tomllib.load(sys.stdin.buffer)["package"]["version"])')
  [[ $cargo_version =~ ^((0|[1-9][0-9]*)\.(0|[1-9][0-9]*))\.0$ ]] ||
    fail "crates/hashi/Cargo.toml version $cargo_version must be X.Y.0"
  version=${BASH_REMATCH[1]}
  reserved=$(jq --arg version "$version" 'any(.versions[]; . == $version)' "$tmp/reservations")
  [[ $reserved == false ]] ||
    fail "testnet-$version already exists; bump the version in crates/hashi/Cargo.toml"
fi
tag="$network-$version"
((${#tag} <= 128)) || fail 'release version exceeds the Docker tag length limit'
metadata=$(jq -cn --arg network "$network" --arg run_id "$run_id" --arg sha "$sha" \
  '{hashi_release: $network, workflow_run_id: $run_id, source_sha: $sha}')
identity=$(GIT_COMMITTER_NAME='github-actions[bot]' \
  GIT_COMMITTER_EMAIL='41898282+github-actions[bot]@users.noreply.github.com' \
  git var GIT_COMMITTER_IDENT)
# Create the annotated object without a local release ref. The remote's
# create-only ref update is the atomic allocation operation.
object_id=$(printf 'object %s\ntype commit\ntag %s\ntagger %s\n\n%s\n' \
  "$sha" "$tag" "$identity" "$metadata" | git mktag)
git push --no-force --no-follow-tags origin "$object_id:refs/tags/$tag" >&2
jq -cn --arg sha "$sha" --arg tag "$tag" '{sha: $sha, release_tag: $tag}'
