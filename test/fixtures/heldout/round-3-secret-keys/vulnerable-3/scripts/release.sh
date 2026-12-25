#!/bin/sh
set -e
export GH_TOKEN=ghp_NotARealKeyQ7ZmNotARealKeyQ7ZmNotARe
gh release create "v$1" --generate-notes
