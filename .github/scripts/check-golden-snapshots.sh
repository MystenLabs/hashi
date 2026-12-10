#!/usr/bin/env bash
# Usage: check-golden-snapshots.sh [base [head]], by default origin/main and HEAD.
# Flags any change head makes to an existing golden snapshot file since its merge base with base;
# new files, and files that already match base, pass.
# A change also passes when a file added in the same diff under .github/golden-changes/ contains
# the line "<path> <new blob id>", or "<path> deleted", so a later edit needs a new acknowledgment.
# Existing files under .github/golden-changes/ must not change either.
# GOLDEN_GATE_ACKS=false ignores acknowledgments, for a PR that doesn't target main.
# Violations only warn unless GOLDEN_GATE_ENFORCE=true, which CI sets.
set -euo pipefail
# GIT_LITERAL_PATHSPECS would turn the :(glob) pathspec below into a literal path that matches nothing.
unset GIT_LITERAL_PATHSPECS
cd "$(git rev-parse --show-toplevel)"

pathspec=':(glob)**/golden_snapshots/**'
acks_dir=.github/golden-changes
base=${1:-origin/main}
head=${2:-HEAD}

for rev in "$base" "$head"; do
	if ! git rev-parse --verify --quiet "$rev^{commit}" >/dev/null; then
		echo "::error::cannot resolve $rev; fetch it first"
		exit 1
	fi
done
if ! merge_base=$(git merge-base "$base" "$head"); then
	echo "::error::no merge base between $base and $head (is the clone shallow?)"
	exit 1
fi

level=warning
if [ "${GOLDEN_GATE_ENFORCE:-false}" = true ]; then
	level=error
fi
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
git diff -z --no-renames --name-status "$merge_base" "$head" -- "$pathspec" >"$tmp/goldens"
git diff -z --no-renames --name-status "$merge_base" "$head" -- "$acks_dir" >"$tmp/acks"
echo "Checking $pathspec in $(git rev-parse --short "$head") against $(git rev-parse --short "$merge_base")"

violations=0
acks=()
while IFS= read -r -d '' status && IFS= read -r -d '' path; do
	if [ "$status" = A ]; then
		acks+=("$path")
		continue
	fi
	echo "::$level file=$path::$path: acknowledgment $status since the merge base; acknowledgment files can't change once added, so restore it and add a new file instead"
	violations=$((violations + 1))
done <"$tmp/acks"

blob() {
	git rev-parse --verify --quiet "$1:$2" || echo deleted
}

acked_by() {
	local ack
	for ack in ${acks[@]+"${acks[@]}"}; do
		if grep -Fxq -- "$1" <<<"$(git show "$head:$ack")"; then
			echo "$ack"
			return 0
		fi
	done
	return 1
}

while IFS= read -r -d '' status && IFS= read -r -d '' path; do
	if [ "$status" = A ]; then
		continue
	fi
	line="$path $(blob "$head" "$path")"
	if [ "$line" = "$path $(blob "$base" "$path")" ]; then
		continue
	fi
	if [ "${GOLDEN_GATE_ACKS:-true}" != true ]; then
		hint="a PR that doesn't target main must leave goldens as they are on main, since GitHub retargets a stacked PR without re-running CI; if this PR is stacked, land its base first, then rebase it onto main"
	elif ack=$(acked_by "$line"); then
		echo "::notice file=$path::$path: golden snapshot $status since the merge base, acknowledged in $ack"
		continue
	else
		hint="if this PR didn't mean to change it, restore it or rebase onto main; if it did, add a new file under $acks_dir/ that gives the reason and contains the line: $line"
	fi
	echo "::$level file=$path::$path: golden snapshot $status since the merge base; existing goldens must not change; $hint"
	violations=$((violations + 1))
done <"$tmp/goldens"

if [ "$violations" -gt 0 ] && [ "$level" = error ]; then
	exit 1
fi
