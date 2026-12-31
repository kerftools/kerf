#!/bin/sh
# Synchronize docs/model/*.md to https://github.com/kerftools/kerf.wiki.git
# Run after clicking "Create the first page" once at https://github.com/kerftools/kerf/wiki.
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
WIKI_URL="https://github.com/kerftools/kerf.wiki.git"
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

git clone "$WIKI_URL" "$TMP_DIR/wiki"

sed \
    -e 's|(the-model\.md)|(The-Model)|g' \
    -e 's|(verification-boundaries\.md)|(Verification-Boundaries)|g' \
    -e 's|(completeness-basis\.md)|(Completeness-Basis)|g' \
    -e 's|(architecture\.md)|(Architecture)|g' \
    -e 's|(\.\./rfcs/README\.md)|(https://github.com/kerftools/kerf/blob/main/docs/rfcs/README.md)|g' \
    "$REPO_ROOT/docs/model/README.md" > "$TMP_DIR/wiki/Home.md"
cp "$REPO_ROOT/docs/model/the-model.md"               "$TMP_DIR/wiki/The-Model.md"
cp "$REPO_ROOT/docs/model/verification-boundaries.md" "$TMP_DIR/wiki/Verification-Boundaries.md"
cp "$REPO_ROOT/docs/model/completeness-basis.md"      "$TMP_DIR/wiki/Completeness-Basis.md"
cp "$REPO_ROOT/docs/model/architecture.md"            "$TMP_DIR/wiki/Architecture.md"

cat > "$TMP_DIR/wiki/_Sidebar.md" <<'EOF'
### Kerf 1.0 Living Model
* [[Home]]
* [[The Model|The-Model]]
* [[Verification Boundaries|Verification-Boundaries]]
* [[Completeness Basis|Completeness-Basis]]
* [[Architecture]]

### Contracts (`main`)
* [RFC Registry](https://github.com/kerftools/kerf/blob/main/docs/rfcs/README.md)
* [AGENTS.md](https://github.com/kerftools/kerf/blob/main/AGENTS.md)
* [Basis Manifests](https://github.com/kerftools/kerf/tree/main/docs/basis)
EOF

cd "$TMP_DIR/wiki"
git add -A
if ! git diff --cached --quiet; then
    git commit -m "docs(wiki): sync living model pages from kerf main"
    git push origin HEAD
    echo "Wiki synchronized cleanly."
else
    echo "Wiki already up to date."
fi
