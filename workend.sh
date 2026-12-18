#!/usr/bin/env bash
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
set -exuo pipefail

proj="$1"
name="$2"

if ! test -d "$proj"; then
	echo "subproject $proj does no exist"
	exit 1
fi

git subtree merge -P $proj $name
git worktree remove .work/$name 
git branch -d $name

echo "removed worktree: $PWD/.work/$name"
