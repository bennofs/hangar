#!/usr/bin/env bash
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

proj="$1"
name="$2"

if ! test -d "$proj"; then
	echo "subproject $proj does no exist"
	exit 1
fi

git worktree add -b "$name" .work/$name $(git subtree split -P $proj)

echo "added worktree: $PWD/.work/$name"
